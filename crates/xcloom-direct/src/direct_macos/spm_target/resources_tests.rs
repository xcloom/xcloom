use super::*;
use crate::direct_macos::keys::CasCounters;
use crate::spm_graph::{ResolvedSpmTarget, SpmTargetType, StatHashCache};
use std::sync::Mutex;

fn make_ib_spec(
    pkg_root: &Path,
    target_dir: &Path,
    module_name: &str,
    resources: Vec<PbxResourceItem>,
    copy_resources: Vec<PathBuf>,
) -> ResolvedSpmTarget {
    ResolvedSpmTarget {
        key: format!("remote-ui-kit::{module_name}"),
        package_identity: "remote-ui-kit".into(),
        package_name: "RemoteUIKit".into(),
        package_root: pkg_root.to_path_buf(),
        name: module_name.into(),
        module_name: module_name.into(),
        target_type: SpmTargetType::Regular,
        target_dir: target_dir.to_path_buf(),
        public_headers_dir: None,
        sources: Vec::new(),
        resources,
        copy_resources,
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
    }
}

#[test]
fn build_spm_resource_bundle_compiles_ib_with_cas_keeps_copy_verbatim_and_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("BundlePkg");
    let target_dir = pkg_root.join("Sources/RemoteUIKit");
    fs::create_dir_all(target_dir.join("en.lproj")).unwrap();
    let xib = target_dir.join("Panel.xib");
    let sb = target_dir.join("en.lproj/Main.storyboard");
    let copied = target_dir.join("Copied.xib");
    fs::write(&xib, "<document type='xib'/>").unwrap();
    fs::write(&sb, "<document type='storyboard'/>").unwrap();
    fs::write(&copied, "<document copied='1'/>").unwrap();

    let cache_dir = td.path().join("bundle_cache");
    let out_dir = td.path().join("bundle_out");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let bname = Some("RemoteUIKit_RemoteUIKit.bundle".to_string());
    let families = vec!["iphone".to_string(), "ipad".to_string()];

    // 1. Missing `ibtool_bin` fails closed with `DirectUnsupportedError`.
    let tc_no_ib = super::super::super::tests::synthetic_test_toolchain(td.path(), None);
    let counters_no_ib = CasCounters::default();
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
        counters: &counters_no_ib,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let spec_xib = make_ib_spec(
        &pkg_root,
        &target_dir,
        "RemoteUIKit",
        vec![PbxResourceItem::BundleFile(xib.clone())],
        Vec::new(),
    );
    let err_missing = build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_xib,
            source_root: &pkg_root,
            out_dir: &out_dir,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_no_ib,
    )
    .unwrap_err();
    assert!(
        crate::unsupported::DirectUnsupportedError::find(&err_missing).is_some()
            && format!("{err_missing:#}").contains("[interface-builder]")
            && format!("{err_missing:#}").contains("ibtool"),
        "missing ibtool must fail closed with DirectUnsupportedError, got: {err_missing:#}"
    );

    // 2. Stub `ibtool` compiles unlocalized `.xib` -> `.nib`, localized `.storyboard` ->
    //    `en.lproj/*.storyboardc`, passes `<package>_<target>` as `--module`, keeps
    //    `.copy(...)` `.xib` verbatim, hits CAS on repeat, and independently misses CAS when
    //    module name, deployment target, or device family changes.
    let inv_log = td.path().join("ibtool.log");
    let fake_ibtool = td.path().join("fake-ibtool.sh");
    xcloom_test_support::write_cached_stub_script(
        &fake_ibtool,
        &format!(
            r#"#!/bin/sh
set -eu
mode=""
out_dir=""
module=""
min_os=""
devs=""
inp=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --compilation-directory) mode="compile"; out_dir="$2"; shift 2 ;;
    --link) mode="link"; out_dir="$2"; shift 2 ;;
    --module) module="$2"; shift 2 ;;
    --minimum-deployment-target) min_os="$2"; shift 2 ;;
    --target-device)
      if [ -n "$devs" ]; then devs="$devs,$2"; else devs="$2"; fi
      shift 2
      ;;
    --errors|--warnings|--notices|--auto-activate-custom-fonts) shift ;;
    *) inp="$1"; shift ;;
  esac
done
printf '%s|%s|%s|%s|%s\n' "$mode" "$module" "$min_os" "$devs" "$(basename "$inp")" >> "{log}"
if [ "$mode" = "compile" ]; then
  case "$inp" in
    *.xib)
      base=$(basename "$inp" .xib)
      printf 'nib:%s:%s:%s' "$module" "$min_os" "$devs" > "$out_dir/$base.nib"
      ;;
    *.storyboard)
      base=$(basename "$inp" .storyboard)
      mkdir -p "$out_dir/$base.storyboardc"
      printf 'sbc:%s:%s:%s' "$module" "$min_os" "$devs" > "$out_dir/$base.storyboardc/Info.plist"
      ;;
  esac
elif [ "$mode" = "link" ]; then
  base=$(basename "$inp")
  cp -R "$inp" "$out_dir/$base"
fi
"#,
            log = inv_log.display()
        ),
    );
    let mut tc = super::super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc.ibtool_bin = Some(fake_ibtool);

    let spec_full = make_ib_spec(
        &pkg_root,
        &target_dir,
        "RemoteUIKit",
        vec![
            PbxResourceItem::BundleFile(xib.clone()),
            PbxResourceItem::LocalizedFile {
                lang: "en".into(),
                path: sb.clone(),
            },
        ],
        vec![copied.clone()],
    );
    let counters_1 = CasCounters::default();
    let ctx_1 = DirectBuildCtx {
        tc: &tc,
        counters: &counters_1,
        ..ctx_no_ib
    };
    let (built_name, gen_sym) = build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_full,
            source_root: &pkg_root,
            out_dir: &out_dir,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_1,
    )
    .expect("SwiftPM IB bundle build must succeed with ibtool");
    assert_eq!(built_name, bname);
    assert!(gen_sym.is_none());

    let bundle_dir = out_dir.join("RemoteUIKit_RemoteUIKit.bundle");
    assert_eq!(
        fs::read_to_string(bundle_dir.join("Panel.nib")).unwrap(),
        "nib:RemoteUIKit_RemoteUIKit:17.0:iphone,ipad"
    );
    assert!(
        !bundle_dir.join("Panel.xib").exists(),
        "compiled .xib must not be copied raw into bundle"
    );
    assert_eq!(
        fs::read_to_string(bundle_dir.join("en.lproj/Main.storyboardc/Info.plist")).unwrap(),
        "sbc:RemoteUIKit_RemoteUIKit:17.0:iphone,ipad"
    );
    assert!(
        !bundle_dir.join("en.lproj/Main.storyboard").exists(),
        "compiled .storyboard must not be copied raw into bundle"
    );
    assert_eq!(
        fs::read_to_string(bundle_dir.join("Copied.xib")).unwrap(),
        "<document copied='1'/>",
        "copy_resources .xib must remain verbatim and uncompiled"
    );
    assert!(
        !bundle_dir.join("Copied.nib").exists(),
        "copy_resources .xib must never be compiled by ibtool"
    );
    let log_count_1 = fs::read_to_string(&inv_log).unwrap().lines().count();
    assert_eq!(log_count_1, 3, "expected 2 compiles + 1 storyboard link");

    // Second build with identical inputs hits CAS with zero new ibtool invocations.
    let out_dir_2 = td.path().join("bundle_out_2");
    fs::create_dir_all(&out_dir_2).unwrap();
    let counters_2 = CasCounters::default();
    let ctx_2 = DirectBuildCtx {
        tc: &tc,
        counters: &counters_2,
        ..ctx_no_ib
    };
    build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_full,
            source_root: &pkg_root,
            out_dir: &out_dir_2,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_2,
    )
    .expect("warm CAS SwiftPM IB bundle build must succeed");
    let log_count_2 = fs::read_to_string(&inv_log).unwrap().lines().count();
    assert_eq!(
        log_count_2, log_count_1,
        "second identical build must hit ibtool CAS"
    );
    assert!(out_dir_2
        .join("RemoteUIKit_RemoteUIKit.bundle/Panel.nib")
        .is_file());

    // Independent CAS miss 1: mutating ONLY the IB module name (hyphenated package/target,
    // without c99 conversion, keeping min_os and device_families fixed).
    let out_dir_mod = td.path().join("bundle_out_mod");
    fs::create_dir_all(&out_dir_mod).unwrap();
    let mut spec_other_mod = make_ib_spec(
        &pkg_root,
        &target_dir,
        "My_Lib",
        vec![PbxResourceItem::BundleFile(xib.clone())],
        Vec::new(),
    );
    spec_other_mod.package_name = "hy-pkg".into();
    spec_other_mod.name = "My-Lib".into();
    let hy_bname = Some("hy-pkg_My-Lib.bundle".to_string());
    build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_other_mod,
            source_root: &pkg_root,
            out_dir: &out_dir_mod,
            expected_resource_bundle_name: &hy_bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_2,
    )
    .expect("hyphenated package/target IB build must succeed");
    let log_count_mod = fs::read_to_string(&inv_log).unwrap().lines().count();
    assert_eq!(
        log_count_mod,
        log_count_2 + 1,
        "changing only IB module name must miss CAS"
    );
    assert_eq!(
        fs::read_to_string(out_dir_mod.join("hy-pkg_My-Lib.bundle/Panel.nib")).unwrap(),
        "nib:hy-pkg_My-Lib:17.0:iphone,ipad",
        "ibtool --module must preserve raw <package>_<target> without c99 conversion"
    );

    // Independent CAS miss 2: mutating ONLY deployment target (`17.0` -> `18.0`).
    let out_dir_os = td.path().join("bundle_out_os");
    fs::create_dir_all(&out_dir_os).unwrap();
    build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_xib,
            source_root: &pkg_root,
            out_dir: &out_dir_os,
            expected_resource_bundle_name: &bname,
            min_os: "18.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_2,
    )
    .expect("different min_os IB build must succeed");
    let log_count_os = fs::read_to_string(&inv_log).unwrap().lines().count();
    assert_eq!(
        log_count_os,
        log_count_mod + 1,
        "changing only min_os must miss CAS"
    );
    assert_eq!(
        fs::read_to_string(out_dir_os.join("RemoteUIKit_RemoteUIKit.bundle/Panel.nib")).unwrap(),
        "nib:RemoteUIKit_RemoteUIKit:18.0:iphone,ipad",
        "CAS key must distinguish deployment target independently"
    );

    // Independent CAS miss 3: mutating ONLY target device families (`[iphone, ipad]` -> `[iphone]`).
    let out_dir_dev = td.path().join("bundle_out_dev");
    fs::create_dir_all(&out_dir_dev).unwrap();
    let iphone_only = vec!["iphone".to_string()];
    build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_xib,
            source_root: &pkg_root,
            out_dir: &out_dir_dev,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &iphone_only,
            has_swift_sources: false,
        },
        &ctx_2,
    )
    .expect("different device_families IB build must succeed");
    let log_count_dev = fs::read_to_string(&inv_log).unwrap().lines().count();
    assert_eq!(
        log_count_dev,
        log_count_os + 1,
        "changing only device_families must miss CAS"
    );
    assert_eq!(
        fs::read_to_string(out_dir_dev.join("RemoteUIKit_RemoteUIKit.bundle/Panel.nib")).unwrap(),
        "nib:RemoteUIKit_RemoteUIKit:17.0:iphone",
        "CAS key must distinguish target device families independently"
    );

    // 3. Failing `ibtool` exits non-zero -> fails closed.
    let out_dir_3 = td.path().join("bundle_out_3");
    fs::create_dir_all(&out_dir_3).unwrap();
    let fail_ibtool = td.path().join("fail-ibtool.sh");
    xcloom_test_support::write_cached_stub_script(
        &fail_ibtool,
        "#!/bin/sh\necho 'ibtool unsupported device family' >&2\nexit 1\n",
    );
    let mut tc_fail = super::super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc_fail.ibtool_bin = Some(fail_ibtool);
    tc_fail.xcode_product_build = "27FAIL".into();
    let ctx_fail = DirectBuildCtx {
        tc: &tc_fail,
        counters: &counters_2,
        ..ctx_no_ib
    };
    let err_fail = build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_xib,
            source_root: &pkg_root,
            out_dir: &out_dir_3,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_fail,
    )
    .unwrap_err();
    assert!(
        format!("{err_fail:#}").contains("ibtool"),
        "non-zero ibtool must fail closed, got: {err_fail:#}"
    );

    // 3b. `ibtool` exiting 0 without producing a `.nib` fails closed BEFORE committing to CAS,
    //     leaving the cache unpoisoned so a subsequent valid build with the same key succeeds.
    let empty_ibtool = td.path().join("empty-ibtool.sh");
    xcloom_test_support::write_cached_stub_script(&empty_ibtool, "#!/bin/sh\nexit 0\n");
    let mut tc_empty = super::super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc_empty.ibtool_bin = Some(empty_ibtool);
    tc_empty.xcode_product_build = "27EMPTY".into();
    let ctx_empty = DirectBuildCtx {
        tc: &tc_empty,
        counters: &counters_2,
        ..ctx_no_ib
    };
    let err_empty = build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_xib,
            source_root: &pkg_root,
            out_dir: &out_dir_3,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_empty,
    )
    .unwrap_err();
    assert!(
        format!("{err_empty:#}").contains("without producing a .nib"),
        "empty ibtool output must fail closed, got: {err_empty:#}"
    );
    let mut tc_recover = tc.clone();
    tc_recover.xcode_product_build = "27EMPTY".into();
    let ctx_recover = DirectBuildCtx {
        tc: &tc_recover,
        counters: &counters_2,
        ..ctx_no_ib
    };
    build_spm_resource_bundle(
        &SpmResourceBundleSpec {
            spec: &spec_xib,
            source_root: &pkg_root,
            out_dir: &out_dir_3,
            expected_resource_bundle_name: &bname,
            min_os: "17.0",
            device_families: &families,
            has_swift_sources: false,
        },
        &ctx_recover,
    )
    .expect("unpoisoned CAS key must succeed on subsequent valid ibtool run");

    // 4. Symlinked `.xib` escaping `package_root` fails closed before invoking `ibtool`.
    #[cfg(unix)]
    {
        let outside_xib = td.path().join("Outside.xib");
        fs::write(&outside_xib, "<document/>").unwrap();
        let esc_xib = target_dir.join("Esc.xib");
        std::os::unix::fs::symlink(&outside_xib, &esc_xib).unwrap();
        let spec_esc = make_ib_spec(
            &pkg_root,
            &target_dir,
            "RemoteUIKit",
            vec![PbxResourceItem::BundleFile(esc_xib)],
            Vec::new(),
        );
        let err_esc = build_spm_resource_bundle(
            &SpmResourceBundleSpec {
                spec: &spec_esc,
                source_root: &pkg_root,
                out_dir: &out_dir_3,
                expected_resource_bundle_name: &bname,
                min_os: "17.0",
                device_families: &families,
                has_swift_sources: false,
            },
            &ctx_1,
        )
        .unwrap_err();
        assert!(
            format!("{err_esc:#}").contains("escapes package root"),
            "escaping IB symlink must fail closed, got: {err_esc:#}"
        );
    }
}

#[test]
fn duplicate_flattened_spm_ib_and_resource_destinations_fail_closed() {
    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("DupPkg");
    let target_dir = pkg_root.join("Sources/Dup");
    fs::create_dir_all(target_dir.join("A")).unwrap();
    fs::create_dir_all(target_dir.join("B")).unwrap();
    fs::create_dir_all(target_dir.join("en.lproj")).unwrap();
    fs::create_dir_all(target_dir.join("fr.lproj")).unwrap();

    let xib_a = target_dir.join("A/Card.xib");
    let xib_b = target_dir.join("B/Card.xib");
    let nib_b = target_dir.join("B/Card.nib");
    let sb_a = target_dir.join("A/Main.storyboard");
    let sb_b = target_dir.join("B/Main.storyboard");
    let xib_en = target_dir.join("en.lproj/Card.xib");
    let xib_fr = target_dir.join("fr.lproj/Card.xib");
    fs::write(&xib_a, "<document a='1'/>").unwrap();
    fs::write(&xib_b, "<document b='1'/>").unwrap();
    fs::write(&nib_b, b"NIBArchive").unwrap();
    fs::write(&sb_a, "<document sb='a'/>").unwrap();
    fs::write(&sb_b, "<document sb='b'/>").unwrap();
    fs::write(&xib_en, "<document en='1'/>").unwrap();
    fs::write(&xib_fr, "<document fr='1'/>").unwrap();

    // 1. Duplicate unlocalized `.xib` across subdirectories -> fails closed.
    let mut spec_dup_xib = make_ib_spec(
        &pkg_root,
        &target_dir,
        "Dup",
        vec![
            PbxResourceItem::BundleFile(xib_a.clone()),
            PbxResourceItem::BundleFile(xib_b.clone()),
        ],
        Vec::new(),
    );
    spec_dup_xib.package_name = "DupPkg".into();
    let err_xib = collect_confined_spm_ib_entries(&spec_dup_xib, &pkg_root).unwrap_err();
    let msg_xib = format!("{err_xib:#}");
    assert!(
        msg_xib.contains("multiple resources named 'Card.xib' in target 'Dup'"),
        "duplicate .xib must fail closed, got: {msg_xib}"
    );

    // 2. Duplicate unlocalized `.storyboard` -> fails closed before `ibtool --link`.
    let mut spec_dup_sb = make_ib_spec(
        &pkg_root,
        &target_dir,
        "Dup",
        vec![
            PbxResourceItem::BundleFile(sb_a),
            PbxResourceItem::BundleFile(sb_b),
        ],
        Vec::new(),
    );
    spec_dup_sb.package_name = "DupPkg".into();
    let err_sb = collect_confined_spm_ib_entries(&spec_dup_sb, &pkg_root).unwrap_err();
    let msg_sb = format!("{err_sb:#}");
    assert!(
        msg_sb.contains("multiple resources named 'Main.storyboard' in target 'Dup'"),
        "duplicate .storyboard must fail closed, got: {msg_sb}"
    );

    // 3. Processed `Card.xib` colliding with precompiled/copied `Card.nib` -> fails closed.
    let mut spec_xib_vs_nib = make_ib_spec(
        &pkg_root,
        &target_dir,
        "Dup",
        vec![PbxResourceItem::BundleFile(xib_a.clone())],
        vec![nib_b.clone()],
    );
    spec_xib_vs_nib.package_name = "DupPkg".into();
    let ib_single = collect_confined_spm_ib_entries(&spec_xib_vs_nib, &pkg_root).unwrap();
    let err_coll =
        validate_spm_bundle_resource_destinations(&spec_xib_vs_nib, &ib_single).unwrap_err();
    let msg_coll = format!("{err_coll:#}");
    assert!(
        msg_coll.contains("multiple resources named 'Card.nib' in target 'Dup'"),
        ".xib + .nib output collision must fail closed, got: {msg_coll}"
    );

    // 4. Same filename in distinct `.lproj` directories -> succeeds.
    let mut spec_locales = make_ib_spec(
        &pkg_root,
        &target_dir,
        "Dup",
        vec![
            PbxResourceItem::LocalizedFile {
                lang: "en".into(),
                path: xib_en,
            },
            PbxResourceItem::LocalizedFile {
                lang: "fr".into(),
                path: xib_fr,
            },
        ],
        Vec::new(),
    );
    spec_locales.package_name = "DupPkg".into();
    let ok_ib = collect_confined_spm_ib_entries(&spec_locales, &pkg_root).unwrap();
    assert_eq!(ok_ib.len(), 2);
    validate_spm_bundle_resource_destinations(&spec_locales, &ok_ib)
        .expect("distinct locales must not collide");
}
