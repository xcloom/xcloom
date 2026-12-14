use super::*;

fn fake_xcf_slice(
    name: &str,
    linkage: crate::xcframework::XcFrameworkLinkage,
) -> ResolvedXcFrameworkSlice {
    let dir = PathBuf::from(format!("/vendor/{name}.xcframework"));
    let slice_dir = dir.join("ios-arm64-simulator");
    let is_fw = !matches!(
        linkage,
        crate::xcframework::XcFrameworkLinkage::StaticLibrary
    );
    let lib_rel = if is_fw {
        format!("{name}.framework")
    } else {
        format!("lib{name}.a")
    };
    let lib_path = slice_dir.join(&lib_rel);
    let bin_path = if is_fw {
        lib_path.join(name)
    } else {
        lib_path.clone()
    };
    ResolvedXcFrameworkSlice {
        xcframework_dir: dir,
        xcframework_name: name.to_string(),
        info: crate::xcframework::XcFrameworkSliceInfo {
            library_identifier: "ios-arm64-simulator".into(),
            library_path: lib_rel,
            binary_path: None,
            headers_path: None,
            bitcode_symbol_maps_path: None,
            debug_symbols_path: None,
            supported_platform: "ios".into(),
            supported_platform_variant: Some("simulator".into()),
            supported_architectures: vec!["arm64".into()],
        },
        slice_dir,
        library_path: lib_path,
        binary_path: bin_path,
        binary_rel_in_framework: is_fw.then(|| PathBuf::from(name)),
        framework_name: is_fw.then(|| name.to_string()),
        headers_dir: None,
        modulemap_path: None,
        swiftmodule_search_dir: None,
        companion_bundles: Vec::new(),
        linkage,
    }
}

fn fake_built_dep(
    name: &str,
    product_type: &str,
    framework_bundle: Option<PathBuf>,
    xcfs: Vec<ResolvedXcFrameworkSlice>,
) -> BuiltDirectTarget {
    BuiltDirectTarget {
        product_name: name.into(),
        module_name: name.into(),
        bundle_id: format!("io.xcloom.{name}"),
        short_version: "1.0".into(),
        product_type: product_type.into(),
        link_path: Some(PathBuf::from(format!("/out/{name}"))),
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
        framework_bundle,
        appex_bundle: None,
        resource_bundle: None,
        bundle_digest: String::new(),
        explicit_entitlements: None,
        resolved_xcframeworks: xcfs,
        has_cxx: false,
        pre_signed: false,
        embedded_profile_bundle_id: None,
        embedded_dynamic_spm_frameworks: Vec::new(),
        hot_entry: None,
    }
}

#[test]
fn static_xcframework_does_not_cross_dynamic_framework_boundary_and_dedups_across_deps() {
    use crate::xcframework::XcFrameworkLinkage;
    let static_xcf = fake_xcf_slice("StaticSDK", XcFrameworkLinkage::StaticLibrary);
    let dyn_xcf = fake_xcf_slice("DynamicSDK", XcFrameworkLinkage::DynamicFramework);
    let app = target_with_settings(&[]);

    // 1. Dynamic framework dependency owns StaticSDK: App must NOT link StaticSDK even if
    //    present in transitive spec_xcframeworks.
    let dyn_fw = fake_built_dep(
        "CoreUI",
        "com.apple.product-type.framework",
        Some(PathBuf::from("/out/CoreUI.framework")),
        vec![static_xcf.clone()],
    );
    let spec_xcfs_1 = [static_xcf.clone(), dyn_xcf.clone()];
    let effective = collect_effective_xcframeworks_for_link(&app, &[], &[&dyn_fw], &spec_xcfs_1);
    let names: Vec<&str> = effective
        .iter()
        .map(|x| x.xcframework_name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["DynamicSDK"],
        "StaticSDK inside dynamic CoreUI.framework must not propagate into App"
    );

    // 1b. Dynamic XCFramework owned only by a dynamic framework dependency (e.g. WMF.framework ->
    //     RiveRuntime.xcframework) must NOT propagate into a sibling appex that links CoreUI.framework
    //     without directly depending on DynamicSDK, while a target that DOES directly depend on
    //     DynamicSDK still links it.
    let dyn_fw_with_dyn_xcf = fake_built_dep(
        "WMF",
        "com.apple.product-type.framework",
        Some(PathBuf::from("/out/WMF.framework")),
        vec![dyn_xcf.clone()],
    );
    let transitive_only = collect_effective_xcframeworks_for_link(
        &app,
        &[],
        &[&dyn_fw_with_dyn_xcf],
        std::slice::from_ref(&dyn_xcf),
    );
    assert!(
        transitive_only.is_empty(),
        "DynamicSDK owned by dynamic WMF.framework must not propagate to non-direct consumer: {transitive_only:?}"
    );
    let mut direct_app = app.clone();
    direct_app
        .xcframeworks
        .push(dyn_xcf.xcframework_dir.clone());
    let direct_kept = collect_effective_xcframeworks_for_link(
        &direct_app,
        &[],
        &[&dyn_fw_with_dyn_xcf],
        std::slice::from_ref(&dyn_xcf),
    );
    assert_eq!(
        direct_kept
            .iter()
            .map(|x| x.xcframework_name.as_str())
            .collect::<Vec<_>>(),
        vec!["DynamicSDK"],
        "target directly depending on DynamicSDK must still link it"
    );

    // 2. Static library dependency + direct spec_xcframeworks both include StaticSDK:
    //    StaticSDK must be emitted ONCE and flags deduplicated.
    let static_lib = fake_built_dep(
        "CoreStatic",
        "com.apple.product-type.library.static",
        None,
        vec![static_xcf.clone()],
    );
    let spec_xcfs_2 = [static_xcf.clone(), static_xcf.clone()];
    let deduped =
        collect_effective_xcframeworks_for_link(&app, &[], &[&static_lib, &dyn_fw], &spec_xcfs_2);
    assert_eq!(
        deduped.len(),
        1,
        "duplicate static XCFramework across static dep and spec must be deduplicated"
    );
    let mut flags = Vec::new();
    push_xcf_flags_dedup(&static_xcf, false, &mut flags);
    push_xcf_flags_dedup(&static_xcf, false, &mut flags);
    assert_eq!(
        flags
            .iter()
            .filter(|f| f.ends_with("libStaticSDK.a"))
            .count(),
        1,
        "linker flags must not duplicate static archive path: {flags:?}"
    );

    // 3. Appex dynamic XCFramework emits two `-rpath` pairs: both pairs must survive intact
    //    without dropping the second `-rpath` flag or duplicating pairs on repeated pushes.
    let mut appex_flags = Vec::new();
    push_xcf_flags_dedup(&dyn_xcf, true, &mut appex_flags);
    push_xcf_flags_dedup(&dyn_xcf, true, &mut appex_flags);
    assert_eq!(
        appex_flags
            .windows(2)
            .filter(|w| w[0] == "-rpath" && w[1] == "@executable_path/../../Frameworks")
            .count(),
        1,
        "expected exactly one -rpath @executable_path/../../Frameworks pair: {appex_flags:?}"
    );
    assert_eq!(
        appex_flags
            .windows(2)
            .filter(|w| w[0] == "-rpath" && w[1] == "@executable_path/Frameworks")
            .count(),
        1,
        "expected exactly one -rpath @executable_path/Frameworks pair: {appex_flags:?}"
    );

    // 4. The appex base link flags already carry both rpaths as `-Xlinker` quads, so the
    //    XCFramework repeats are dropped while its `-F` / `-framework` flags survive.
    let base: Vec<String> = [
        "-Xlinker",
        "-rpath",
        "-Xlinker",
        "@executable_path/Frameworks",
        "-Xlinker",
        "-rpath",
        "-Xlinker",
        "@executable_path/../../Frameworks",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut deduped_appex = appex_flags.clone();
    deduped_appex.push("-Xlinker".into());
    deduped_appex.push("-merge_framework".into());
    deduped_appex.push("-Xlinker".into());
    deduped_appex.push("Merged".into());
    drop_rpaths_already_in_base(&base, &mut deduped_appex);
    assert!(
        !deduped_appex.iter().any(|f| f == "-rpath"),
        "rpaths already in base flags must be dropped: {deduped_appex:?}"
    );
    assert!(
        deduped_appex.windows(2).any(|w| w[0] == "-framework"),
        "non-rpath XCFramework flags must survive: {deduped_appex:?}"
    );
    assert!(
        deduped_appex
            .windows(4)
            .any(|w| w == ["-Xlinker", "-merge_framework", "-Xlinker", "Merged"]),
        "unrelated -Xlinker quads must survive: {deduped_appex:?}"
    );

    // 5. A non-appex app base only has `@executable_path/Frameworks`; an rpath the base lacks
    //    is kept.
    let mut app_flags = Vec::new();
    push_xcf_flags_dedup(&dyn_xcf, true, &mut app_flags);
    drop_rpaths_already_in_base(&base[..4], &mut app_flags);
    assert_eq!(
        app_flags
            .windows(2)
            .filter(|w| w[0] == "-rpath")
            .map(|w| w[1].as_str())
            .collect::<Vec<_>>(),
        vec!["@executable_path/../../Frameworks"],
        "only rpaths missing from the base must remain: {app_flags:?}"
    );
}

#[test]
fn product_link_flags_follow_xcode_product_types_even_with_swift_main() {
    use xcloom_core::config::ApplePlatform::{Ios, IosSimulator, TvOs, WatchOs};
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("WidgetsBundle.swift");
    fs::write(&bundle, "@main\nstruct WidgetsBundle: WidgetBundle {}\n").unwrap();
    let flags = |ptype: &str, settings: &[(&str, &str)], ldflags: &[&str], p| {
        let mut t = target_with_settings(settings);
        t.product_type = ptype.into();
        t.sources = vec![crate::pbxproj_build::PbxSourceFile {
            path: bundle.clone(),
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }];
        let ldflags: Vec<String> = ldflags.iter().map(|s| s.to_string()).collect();
        product_link_flags(&t, &ldflags, p)
    };
    let ext = flags(
        "com.apple.product-type.app-extension",
        &[],
        &[],
        IosSimulator,
    );
    assert_eq!(ext.entry_point.as_deref(), Some("_NSExtensionMain"));
    assert_eq!(ext.libs, vec!["-framework", "Foundation"]);
    let ek = flags(
        "com.apple.product-type.extensionkit-extension",
        &[],
        &[],
        Ios,
    );
    assert_eq!(ek.entry_point.as_deref(), Some("_NSExtensionMain"));
    let wk = flags(
        "com.apple.product-type.watchkit2-extension",
        &[],
        &[],
        WatchOs,
    );
    assert_eq!(wk.entry_point.as_deref(), Some("_WKExtensionMain"));
    assert_eq!(wk.libs, vec!["-framework", "WatchKit"]);
    let tv = flags("com.apple.product-type.tv-app-extension", &[], &[], TvOs);
    assert_eq!(tv.entry_point.as_deref(), Some("_TVExtensionMain"));
    assert_eq!(tv.libs, vec!["-framework", "TVServices"]);
    // App Clips link AppClip.framework and have no special entry point.
    let clip = flags(
        "com.apple.product-type.application.on-demand-install-capable",
        &[],
        &[],
        IosSimulator,
    );
    assert_eq!(clip.entry_point, None);
    assert_eq!(clip.libs, vec!["-framework", "AppClip"]);
    let app = flags("com.apple.product-type.application", &[], &[], Ios);
    assert_eq!(app, crate::pbxproj_build::ProductLinkFlags::default());
    // Explicit -e, LD_ENTRY_POINT overrides and an empty LD_ENTRY_POINT.
    for explicit in [
        &["-Xlinker", "-e", "-Xlinker", "_custom"][..],
        &["-Wl,-e,_custom"],
    ] {
        let f = flags("com.apple.product-type.app-extension", &[], explicit, Ios);
        assert_eq!(f.entry_point, None);
    }
    let custom = flags(
        "com.apple.product-type.app-extension",
        &[("LD_ENTRY_POINT", "_myMain")],
        &[],
        Ios,
    );
    assert_eq!(custom.entry_point.as_deref(), Some("_myMain"));
    let off = flags(
        "com.apple.product-type.app-extension",
        &[("LD_ENTRY_POINT", "")],
        &[],
        Ios,
    );
    assert_eq!(off.entry_point, None);
    // Already linked frameworks are not repeated.
    let mut t = target_with_settings(&[]);
    t.product_type = "com.apple.product-type.app-extension".into();
    t.system_frameworks = vec!["Foundation".into()];
    assert!(product_link_flags(&t, &[], Ios).libs.is_empty());
}

fn target_with_settings(pairs: &[(&str, &str)]) -> ResolvedPbxTarget {
    let mut bs = BTreeMap::new();
    for (k, v) in pairs {
        bs.insert((*k).to_string(), (*v).to_string());
    }
    ResolvedPbxTarget {
        id: "T1".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        bundle_id: "io.xcloom.demo".into(),
        product_type: "com.apple.product-type.framework".into(),
        deployment_target: "14.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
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
        build_settings: bs,
        sources: Vec::new(),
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
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    }
}

#[test]
fn mergeable_library_and_merged_binary_type_respect_debug_vs_release() {
    let t_off = target_with_settings(&[]);
    assert!(!target_is_mergeable_library(&t_off));
    assert!(!target_merges_frameworks(&t_off, true));
    assert!(!target_merges_frameworks(&t_off, false));

    let t_mergeable = target_with_settings(&[("MERGEABLE_LIBRARY", "YES")]);
    assert!(target_is_mergeable_library(&t_mergeable));

    let t_auto = target_with_settings(&[("MERGED_BINARY_TYPE", "automatic")]);
    assert!(
        !target_merges_frameworks(&t_auto, true),
        "automatic must keep Debug linking dynamic for fast incremental edits"
    );
    assert!(
        target_merges_frameworks(&t_auto, false),
        "automatic must merge mergeable frameworks in Release"
    );

    let t_manual = target_with_settings(&[("MERGED_BINARY_TYPE", "manual")]);
    assert!(target_merges_frameworks(&t_manual, true));
    assert!(target_merges_frameworks(&t_manual, false));
}

#[test]
fn macho_dynamic_export_digest_fails_closed_on_non_macho_or_truncated() {
    let td = tempfile::tempdir().unwrap();
    let bad = td.path().join("bad.dylib");
    fs::write(&bad, b"not-a-macho").unwrap();
    assert!(compute_macho_dynamic_export_digest(&bad).is_none());
    let missing = td.path().join("missing.dylib");
    assert!(compute_macho_dynamic_export_digest(&missing).is_none());
}

fn build_synthetic_dylib_64(
    header_flags: u32,
    minos: u32,
    include_reexport_lc: bool,
    sym_desc: u16,
    trie_flags: u8,
    sym_addr: u64,
) -> Vec<u8> {
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const MH_DYLIB: u32 = 0x6;
    const LC_SYMTAB: u32 = 0x2;
    const LC_ID_DYLIB: u32 = 0xd;
    const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
    const LC_BUILD_VERSION: u32 = 0x32;
    const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;

    // Minimal export trie: root (term=0, 1 child "_foo" -> child_off) -> child (term=2: flags, addr_uleb, 0 children)
    let mut trie = Vec::new();
    trie.push(0u8); // root terminal size = 0
    trie.push(1u8); // 1 child
    trie.extend_from_slice(b"_foo\0");
    let child_off_pos = trie.len();
    trie.push(0u8); // placeholder uleb128 child_off
    let child_off = trie.len() as u8;
    trie[child_off_pos] = child_off;
    // encode terminal payload: flags (1 byte) + addr (1-byte uleb128 for small addr)
    let addr_byte = (sym_addr & 0x7f) as u8;
    trie.push(2u8); // terminal size = 2
    trie.push(trie_flags);
    trie.push(addr_byte);
    trie.push(0u8); // 0 children

    let mut strtab = vec![0u8];
    let foo_strx = strtab.len() as u32;
    strtab.extend_from_slice(b"_foo\0");

    let mut nlist = Vec::new();
    nlist.extend_from_slice(&foo_strx.to_le_bytes());
    nlist.push(0x0f); // N_SECT | N_EXT
    nlist.push(1); // n_sect
    nlist.extend_from_slice(&sym_desc.to_le_bytes());
    nlist.extend_from_slice(&sym_addr.to_le_bytes());

    // Build load commands
    let mut cmds = Vec::new();
    let mut ncmds = 0u32;

    // LC_ID_DYLIB
    let id_name = b"@rpath/Demo.framework/Demo\0";
    let id_cmdsize = ((24 + id_name.len() + 7) & !7) as u32;
    cmds.extend_from_slice(&LC_ID_DYLIB.to_le_bytes());
    cmds.extend_from_slice(&id_cmdsize.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes()); // name offset
    cmds.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // cur_ver
    cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_ver
    cmds.extend_from_slice(id_name);
    while cmds.len() % 8 != 0 {
        cmds.push(0);
    }
    ncmds += 1;

    if include_reexport_lc {
        let re_name = b"@rpath/Sub.framework/Sub\0";
        let re_cmdsize = ((24 + re_name.len() + 7) & !7) as u32;
        cmds.extend_from_slice(&LC_REEXPORT_DYLIB.to_le_bytes());
        cmds.extend_from_slice(&re_cmdsize.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&0u32.to_le_bytes());
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds.extend_from_slice(re_name);
        while cmds.len() % 8 != 0 {
            cmds.push(0);
        }
        ncmds += 1;
    }

    // LC_BUILD_VERSION (24 bytes)
    cmds.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&1u32.to_le_bytes()); // PLATFORM_MACOS
    cmds.extend_from_slice(&minos.to_le_bytes());
    cmds.extend_from_slice(&0x000f_0000u32.to_le_bytes()); // sdk 15.0
    cmds.extend_from_slice(&0u32.to_le_bytes()); // ntools
    ncmds += 1;

    let trie_off = 32 + cmds.len() + 16 + 24; // after exports_trie (16) + symtab (24)
    let sym_off = trie_off + trie.len();
    let str_off = sym_off + nlist.len();

    // LC_DYLD_EXPORTS_TRIE (16 bytes)
    cmds.extend_from_slice(&LC_DYLD_EXPORTS_TRIE.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&(trie_off as u32).to_le_bytes());
    cmds.extend_from_slice(&(trie.len() as u32).to_le_bytes());
    ncmds += 1;

    // LC_SYMTAB (24 bytes)
    cmds.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&(sym_off as u32).to_le_bytes());
    cmds.extend_from_slice(&1u32.to_le_bytes());
    cmds.extend_from_slice(&(str_off as u32).to_le_bytes());
    cmds.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
    ncmds += 1;

    let mut buf = Vec::new();
    buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&MH_DYLIB.to_le_bytes());
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    buf.extend_from_slice(&header_flags.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
    buf.extend_from_slice(&cmds);
    buf.extend_from_slice(&trie);
    buf.extend_from_slice(&nlist);
    buf.extend_from_slice(&strtab);
    buf
}

#[test]
fn macho_dynamic_export_digest_catches_weak_flags_header_flags_build_ver_and_reexport() {
    const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;
    const N_WEAK_DEF: u16 = 0x0080;
    const EXPORT_WEAK_DEF: u8 = 0x04;

    let base = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, 0, 0, 0x10);
    let d_base = compute_macho_dynamic_export_digest_bytes(&base).expect("valid dylib");

    // Body-only address shift keeps digest identical!
    let shifted = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, 0, 0, 0x48);
    let d_shifted = compute_macho_dynamic_export_digest_bytes(&shifted).unwrap();
    assert_eq!(
        d_base, d_shifted,
        "address-only shift must keep export-surface digest stable"
    );

    // Weak vs strong export flag change (both n_desc and export trie flags) MUST invalidate!
    let weak_desc = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, N_WEAK_DEF, 0, 0x10);
    assert_ne!(
        d_base,
        compute_macho_dynamic_export_digest_bytes(&weak_desc).unwrap(),
        "N_WEAK_DEF n_desc change MUST change export digest"
    );
    let weak_trie =
        build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, 0, EXPORT_WEAK_DEF, 0x10);
    assert_ne!(
        d_base,
        compute_macho_dynamic_export_digest_bytes(&weak_trie).unwrap(),
        "export trie weak-definition flag change MUST change export digest"
    );

    // `MH_APP_EXTENSION_SAFE` Mach-O header flag change MUST invalidate!
    let appext = build_synthetic_dylib_64(
        0x0010_0085 | MH_APP_EXTENSION_SAFE,
        0x000e_0000,
        false,
        0,
        0,
        0x10,
    );
    assert_ne!(
        d_base,
        compute_macho_dynamic_export_digest_bytes(&appext).unwrap(),
        "MH_APP_EXTENSION_SAFE header flag change MUST change export digest"
    );

    // `LC_BUILD_VERSION` minos change MUST invalidate!
    let newer_os = build_synthetic_dylib_64(0x0010_0085, 0x000f_0000, false, 0, 0, 0x10);
    assert_ne!(
        d_base,
        compute_macho_dynamic_export_digest_bytes(&newer_os).unwrap(),
        "LC_BUILD_VERSION minos change MUST change export digest"
    );

    // `LC_REEXPORT_DYLIB` MUST fail closed (`None`) so callers always relink!
    let reexport = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, true, 0, 0, 0x10);
    assert!(
        compute_macho_dynamic_export_digest_bytes(&reexport).is_none(),
        "LC_REEXPORT_DYLIB must fail closed (None)"
    );
}

#[test]
fn collect_dylib_force_load_spm_keys_matches_single_owner_vs_diamond_and_static_xcf() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep};
    use crate::xcframework::XcFrameworkLinkage;

    let make_spm =
        |key: &str, module: &str, xcfs: Vec<ResolvedXcFrameworkSlice>| BuiltDirectSpmTarget {
            key: key.into(),
            module_name: module.into(),
            archive_path: Some(PathBuf::from(format!("/out/lib{module}.a"))),
            archive_digest: None,
            swiftmodule_dir: None,
            swiftmodule_digest: None,
            abi_pruned: false,
            recompiled_this_build: false,
            public_headers_dir: None,
            modulemap_path: None,
            resource_bundle: None,
            resource_bundle_digest: String::new(),
            macro_plugins: Vec::new(),
            xcframeworks: xcfs,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            has_cxx: false,
            has_objc: false,
            hot_entry: None,
            dynamic_framework_bundle: None,
            dynamic_framework_product_name: None,
            dynamic_framework_digest: None,
            dynamic_framework_transitive_only: false,
            dynamic_framework_is_promoted: false,
            compile_framework_dir: None,
        };

    let owned = make_spm("pkg::OwnedUI", "OwnedUI", Vec::new());
    let shared = make_spm("pkg::SharedCore", "SharedCore", Vec::new());
    let static_ffi = make_spm(
        "pkg::RustFfiWrap",
        "RustFfiWrap",
        vec![fake_xcf_slice(
            "LibRustFfi",
            XcFrameworkLinkage::StaticLibrary,
        )],
    );

    let mut compiled = CompiledSpmGraphOut::default();
    compiled
        .graph
        .products_by_name
        .insert("OwnedUI".into(), vec!["pkg::OwnedUI".into()]);
    compiled
        .graph
        .products_by_name
        .insert("SharedCore".into(), vec!["pkg::SharedCore".into()]);
    compiled
        .graph
        .products_by_name
        .insert("RustFfiWrap".into(), vec!["pkg::RustFfiWrap".into()]);
    compiled
        .built_targets
        .insert("pkg::OwnedUI".into(), owned.clone());
    compiled
        .built_targets
        .insert("pkg::SharedCore".into(), shared.clone());
    compiled
        .built_targets
        .insert("pkg::RustFfiWrap".into(), static_ffi.clone());

    let mut fw = target_with_settings(&[]);
    fw.id = "FW".into();
    fw.name = "Kit".into();
    fw.product_type = "com.apple.product-type.framework".into();

    let mut app = target_with_settings(&[]);
    app.id = "APP".into();
    app.name = "App".into();
    app.dependency_target_ids = vec!["FW".into()];
    app.swift_package_products = vec![PbxSwiftPackageProductDep {
        product_name: "SharedCore".into(),
        remote_url: None,
        package_dir: None,
        package_identity: Some("pkg".into()),
    }];

    let proj = PbxProject {
        pbxproj_path: PathBuf::from("/tmp/App.xcodeproj/project.pbxproj"),
        source_root: PathBuf::from("/tmp"),
        targets: vec![fw.clone(), app],
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: BTreeMap::new(),
    };

    let forced =
        collect_dylib_force_load_spm_keys(&fw, &proj, &[owned, shared, static_ffi], &compiled);
    assert!(
        forced.contains("pkg::OwnedUI"),
        "single-owner pure Swift/ObjC SPM archive must be force-loaded for downstream app"
    );
    assert!(
        !forced.contains("pkg::SharedCore"),
        "diamond-shared SPM archive linked directly by downstream app must NOT be force-loaded"
    );
    assert!(
        !forced.contains("pkg::RustFfiWrap"),
        "SPM archive backed by static .xcframework must NOT be force-loaded"
    );
}

#[test]
fn should_force_load_spm_archive_preserves_objc_categories_without_breaking_static_xcf() {
    let make =
        |key: &str, has_objc: bool, xcfs: Vec<ResolvedXcFrameworkSlice>| BuiltDirectSpmTarget {
            key: key.into(),
            module_name: key.into(),
            archive_path: Some(PathBuf::from(format!("/out/lib{key}.a"))),
            archive_digest: None,
            swiftmodule_dir: None,
            swiftmodule_digest: None,
            abi_pruned: false,
            recompiled_this_build: false,
            public_headers_dir: None,
            modulemap_path: None,
            resource_bundle: None,
            resource_bundle_digest: String::new(),
            macro_plugins: Vec::new(),
            xcframeworks: xcfs,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            has_cxx: false,
            has_objc,
            hot_entry: None,
            dynamic_framework_bundle: None,
            dynamic_framework_product_name: None,
            dynamic_framework_digest: None,
            dynamic_framework_transitive_only: false,
            dynamic_framework_is_promoted: false,
            compile_framework_dir: None,
        };

    let objc_cat = make("RSDatabaseObjC", true, Vec::new());
    let pure_swift = make("ArticlesDatabase", false, Vec::new());
    let objc_static_xcf = make(
        "ObjcWrapStaticXcf",
        true,
        vec![fake_xcf_slice(
            "VendorStatic",
            crate::xcframework::XcFrameworkLinkage::StaticLibrary,
        )],
    );
    let second_static_xcf = make(
        "SecondWrapStaticXcf",
        false,
        vec![fake_xcf_slice(
            "OtherStatic",
            crate::xcframework::XcFrameworkLinkage::StaticLibrary,
        )],
    );

    assert!(
        should_force_load_spm_archive(&objc_cat, false, None),
        "app/test executable must force-load ObjC SwiftPM archive so categories load without -ObjC"
    );
    assert!(
        should_force_load_spm_archive(&pure_swift, false, None),
        "app/test executable must force-load Swift SwiftPM archives so @objc/@IBInspectable extensions load without -ObjC"
    );
    assert!(
        should_force_load_spm_archive(&objc_static_xcf, false, None),
        "static .xcframework SwiftPM wrapper must force-load on executables to match Xcode relocatable .o linking"
    );
    assert!(
        should_force_load_spm_archive(&second_static_xcf, false, None),
        "second static .xcframework SwiftPM wrapper must also force-load on executables (no arbitrary >= 2 threshold)"
    );

    let mut dylib_keys = BTreeSet::new();
    dylib_keys.insert("ArticlesDatabase".to_string());
    assert!(should_force_load_spm_archive(
        &pure_swift,
        true,
        Some(&dylib_keys),
    ));
    assert!(!should_force_load_spm_archive(
        &objc_cat,
        true,
        Some(&dylib_keys),
    ));
    assert!(
        should_force_load_spm_archive(&objc_static_xcf, true, None),
        "dylib without explicit key set force-loads ObjC SPM archive"
    );
    assert!(
        !should_force_load_spm_archive(&pure_swift, true, None),
        "dylib without explicit key set does not force-load non-ObjC SPM archive"
    );
}

#[test]
fn filter_xctest_spm_deps_for_host_bundle_loader_deduplicates_host_static_spm_only() {
    let make = |key: &str, fws: Vec<&str>, has_cxx: bool, xcfs: Vec<ResolvedXcFrameworkSlice>| {
        BuiltDirectSpmTarget {
            key: key.to_string(),
            module_name: key.to_string(),
            archive_path: Some(PathBuf::from(format!("/tmp/lib{key}.a"))),
            archive_digest: Some([7u8; 32]),
            swiftmodule_dir: None,
            swiftmodule_digest: None,
            recompiled_this_build: false,
            abi_pruned: false,
            public_headers_dir: None,
            modulemap_path: None,
            resource_bundle: None,
            resource_bundle_digest: String::new(),
            macro_plugins: Vec::new(),
            xcframeworks: xcfs,
            linker_frameworks: fws.into_iter().map(str::to_string).collect(),
            linker_libraries: vec!["sqlite3".to_string()],
            has_cxx,
            has_objc: false,
            hot_entry: None,
            dynamic_framework_bundle: None,
            dynamic_framework_product_name: None,
            dynamic_framework_digest: None,
            dynamic_framework_transitive_only: false,
            dynamic_framework_is_promoted: false,
            compile_framework_dir: None,
        }
    };

    let host_core = make(
        "FactoryCore",
        vec!["Foundation", "SwiftUI"],
        true,
        Vec::new(),
    );
    let test_only = make("FactoryCraftLint", Vec::new(), false, Vec::new());
    let static_xcf_1 = make(
        "VendorStaticWrapper",
        Vec::new(),
        false,
        vec![fake_xcf_slice(
            "VendorStatic",
            crate::xcframework::XcFrameworkLinkage::StaticLibrary,
        )],
    );
    let static_xcf_2 = make(
        "SecondStaticWrapper",
        Vec::new(),
        false,
        vec![fake_xcf_slice(
            "SecondStatic",
            crate::xcframework::XcFrameworkLinkage::StaticLibrary,
        )],
    );

    // Every non-dynamic static SwiftPM archive (including 2+ static .xcframework wrappers) is
    // force-loaded into the host app, so hosted `.xctest` strips all host-owned static archives
    // while keeping test-only archives and dynamic-framework entries intact.
    let mut host_dyn_fw = make("HostDynFw", Vec::new(), false, Vec::new());
    host_dyn_fw.dynamic_framework_bundle = Some(PathBuf::from("/tmp/HostDynFw.framework"));

    let (filtered, host_keys) = filter_xctest_spm_deps_for_host_bundle_loader(
        &[
            host_core.clone(),
            test_only.clone(),
            static_xcf_1.clone(),
            static_xcf_2.clone(),
            host_dyn_fw.clone(),
        ],
        &[host_core, static_xcf_1, static_xcf_2, host_dyn_fw],
    );

    assert!(host_keys.contains("FactoryCore"));
    assert!(!host_keys.contains("FactoryCraftLint"));
    assert!(
        host_keys.contains("VendorStaticWrapper"),
        "host-loaded static-xcf wrapper must be deduplicated from hosted .xctest"
    );
    assert!(
        host_keys.contains("SecondStaticWrapper"),
        "second host-loaded static-xcf wrapper must also be deduplicated from hosted .xctest"
    );
    assert!(
        !host_keys.contains("HostDynFw"),
        "dynamic framework SPM entry is not force-loaded as a static archive"
    );

    let out_core = filtered.iter().find(|a| a.key == "FactoryCore").unwrap();
    assert!(
        out_core.archive_path.is_none() && out_core.archive_digest.is_none(),
        "host-linked static SwiftPM archive must be omitted from hosted .xctest to avoid duplicate Swift metadata"
    );
    assert_eq!(out_core.linker_frameworks, vec!["Foundation", "SwiftUI"]);
    assert_eq!(out_core.linker_libraries, vec!["sqlite3"]);
    assert!(out_core.has_cxx);

    let out_lint = filtered
        .iter()
        .find(|a| a.key == "FactoryCraftLint")
        .unwrap();
    assert!(out_lint.archive_path.is_some());

    for xcf_key in ["VendorStaticWrapper", "SecondStaticWrapper"] {
        let out_xcf = filtered.iter().find(|a| a.key == xcf_key).unwrap();
        assert!(
            out_xcf.archive_path.is_none() && out_xcf.archive_digest.is_none(),
            "{xcf_key} must be deduplicated from hosted .xctest"
        );
    }
    let out_dyn = filtered.iter().find(|a| a.key == "HostDynFw").unwrap();
    assert!(out_dyn.dynamic_framework_bundle.is_some());
}

#[test]
fn other_ldflags_file_taking_tokens_fold_into_link_cache_key_inputs() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path();
    let exp = src.join("exports.txt");
    let unexp = src.join("unexports.txt");
    let order = src.join("app.order");
    let vendor = src.join("libVendor.a");
    let sect = src.join("embed.bin");
    let listed_obj = src.join("extra.o");
    let filelist = src.join("objs.filelist");
    fs::write(&exp, b"_keep_v1\n").unwrap();
    fs::write(&unexp, b"_hide_v1\n").unwrap();
    fs::write(&order, b"_main\n").unwrap();
    fs::write(&vendor, b"archive-v1").unwrap();
    fs::write(&sect, b"section-v1").unwrap();
    fs::write(&listed_obj, b"obj-v1").unwrap();
    fs::write(&filelist, format!("{}\n", listed_obj.display())).unwrap();

    let flags: Vec<String> = vec![
        "-Xlinker".into(),
        "-exported_symbols_list".into(),
        "-Xlinker".into(),
        "exports.txt".into(),
        format!("-Wl,-unexported_symbols_list,{}", unexp.display()),
        "-order_file".into(),
        order.display().to_string(),
        "-force_load".into(),
        vendor.display().to_string(),
        "-Wl,-sectcreate,__TEXT,__custom,".to_string() + &sect.display().to_string(),
        "-filelist".into(),
        filelist.display().to_string(),
    ];

    let found = collect_other_ldflags_input_files(&flags, src);
    for expected in [&exp, &unexp, &order, &vendor, &sect, &filelist, &listed_obj] {
        assert!(
            found.contains(expected),
            "expected {} in extracted OTHER_LDFLAGS inputs {found:?}",
            expected.display()
        );
    }

    let compute_key = || {
        let inputs: Vec<LinkKeyInput> = collect_other_ldflags_input_files(&flags, src)
            .into_iter()
            .map(LinkKeyInput::File)
            .collect();
        compute_link_cache_key_with_stat_cache(
            &LinkKeyInputs {
                tc_domain: &[9u8; 32],
                triple: "arm64-apple-ios18.0",
                is_dylib: false,
                is_appex: false,
                is_debug: true,
                install_name: None,
                source_root: src,
                normalized_link_flags: &flags,
                ordered_inputs: &inputs,
                cocoapods_state_digest: None,
            },
            None,
        )
        .unwrap()
    };

    let k0 = compute_key();
    fs::write(&exp, b"_keep_v2\n").unwrap();
    let k1 = compute_key();
    assert_ne!(
        k0, k1,
        "edit to -exported_symbols_list must invalidate link key"
    );

    fs::write(&order, b"_other\n").unwrap();
    let k2 = compute_key();
    assert_ne!(k1, k2, "edit to -order_file must invalidate link key");

    fs::write(&vendor, b"archive-v2").unwrap();
    let k3 = compute_key();
    assert_ne!(
        k2, k3,
        "edit to -force_load archive must invalidate link key"
    );

    fs::write(&sect, b"section-v2").unwrap();
    let k4 = compute_key();
    assert_ne!(
        k3, k4,
        "edit to -sectcreate payload must invalidate link key"
    );

    fs::write(&listed_obj, b"obj-v2").unwrap();
    let k5 = compute_key();
    assert_ne!(k4, k5, "edit to -filelist entry must invalidate link key");
}

#[test]
fn swift_only_objcxx_target_links_libcxx_automatically() {
    let mut settings = BTreeMap::new();
    settings.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objcxx".into());
    let swift_only_target = ResolvedPbxTarget {
        id: "T_SWIFT_CXX".into(),
        name: "SwiftCxxApp".into(),
        product_name: "SwiftCxxApp".into(),
        module_name: "SwiftCxxApp".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.swiftcxx".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: vec![crate::pbxproj_build::PbxSourceFile {
            path: PathBuf::from("App.swift"),
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }],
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
        build_settings: settings,
        settings_diagnostics: Vec::new(),
    };
    let tc_facts = ToolchainFacts {
        platform: xcloom_core::config::ApplePlatform::IosSimulator,
        sdk_target: xcloom_core::config::SdkTarget::from_platform(
            xcloom_core::config::ApplePlatform::IosSimulator,
        ),
        developer_dir: PathBuf::from("/Xcode/Contents/Developer"),
        sdk_path: PathBuf::from("/Xcode/SDKs/iPhoneSimulator.sdk"),
        sdk_version: "18.0".to_string(),
        toolchain_usr_dir: PathBuf::from("/Xcode/Toolchains/usr"),
        platform_dev_dir: PathBuf::from("/Xcode/Platforms/iPhoneSimulator.platform/Developer"),
        swift_version: "6.0".to_string(),
        clang_version: "17.0".to_string(),
        tc_domain: [0u8; 32],
        swift_concurrency_min_target: None,
        frontend_plugin_args: Vec::new(),
        session_file: None,
        has_swift_frontend: true,
        has_tc_swift_plat_lib: false,
        has_plat_private_frameworks: false,
        has_plat_usr_lib: false,
        has_xctest_swift_support: false,
        has_swift_testing_framework: false,
        testing_swift_flags: Vec::new(),
        test_framework_search_dirs: Vec::new(),
    };
    let has_libcxx = |target: &ResolvedPbxTarget, dep_has_cxx: bool| -> bool {
        let deps = if dep_has_cxx {
            vec![LinkDepFact {
                module_name: "CxxDep".to_string(),
                product_name: "CxxDep".to_string(),
                product_type: "com.apple.product-type.library.static".to_string(),
                link_path: Some(PathBuf::from("/tmp/libCxxDep.a")),
                framework_bundle: None,
                is_mergeable: false,
                has_cxx: true,
                has_swift: false,
                has_spm_deps: false,
                is_appex_or_app: false,
                dynamic_export_digest: None,
            }]
        } else {
            Vec::new()
        };
        let (_, dep_link_flags, _) = build_link_flags_and_key_flags_pure(
            &LinkFlagsSpec {
                target,
                is_dylib: false,
                is_appex: false,
                is_unit_test: false,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: true,
                install_name: None,
                triple: "arm64-apple-ios17.0-simulator",
                filtered_other_ldflags: &[],
                ld_setting_flags: &[],
                product_entry_point: None,
                product_libs: &[],
                linked_deps: &deps,
                spm_deps: &[],
                all_linked_xcfs: &[],
                has_simulator_entitlements: false,
                llvm_lto: LlvmLtoMode::Off,
            },
            &tc_facts,
        );
        dep_link_flags.iter().any(|f| f == "-lc++")
    };
    assert!(
        has_libcxx(&swift_only_target, false),
        "Swift-only target with SWIFT_OBJC_INTEROP_MODE=objcxx must link -lc++"
    );

    let mut plain_target = swift_only_target.clone();
    plain_target.build_settings.clear();
    assert!(!has_libcxx(&plain_target, false));
    assert!(has_libcxx(&plain_target, true));
}

#[test]
fn dynamic_spm_product_links_as_framework_and_clears_encapsulated_static_archives() {
    let target = target_with_settings(&[]);
    let tc_facts = ToolchainFacts {
        platform: xcloom_core::config::ApplePlatform::IosSimulator,
        sdk_target: xcloom_core::config::SdkTarget::from_platform(
            xcloom_core::config::ApplePlatform::IosSimulator,
        ),
        developer_dir: PathBuf::from("/Xcode/Contents/Developer"),
        sdk_path: PathBuf::from("/Xcode/SDKs/iPhoneSimulator.sdk"),
        sdk_version: "27.2".to_string(),
        toolchain_usr_dir: PathBuf::from("/Xcode/Toolchains/usr"),
        platform_dev_dir: PathBuf::from("/Xcode/Platforms/iPhoneSimulator.platform/Developer"),
        swift_version: "6.4.2".to_string(),
        clang_version: "17.0".to_string(),
        tc_domain: [0u8; 32],
        swift_concurrency_min_target: None,
        frontend_plugin_args: Vec::new(),
        session_file: None,
        has_swift_frontend: true,
        has_tc_swift_plat_lib: false,
        has_plat_private_frameworks: false,
        has_plat_usr_lib: false,
        has_xctest_swift_support: false,
        has_swift_testing_framework: false,
        testing_swift_flags: Vec::new(),
        test_framework_search_dirs: Vec::new(),
    };
    let dyn_fw_path = PathBuf::from("/work/PackageFrameworks/Account.framework");
    let transitive_dyn_fw_path = PathBuf::from("/work/PackageFrameworks/FeedFinder.framework");
    let spm_facts = vec![
        SpmLinkFact {
            key: "account::Account".to_string(),
            archive_path: None,
            archive_digest: None,
            dynamic_framework_bundle: Some(dyn_fw_path.clone()),
            link_dynamic_framework: true,
            force_load: false,
            has_cxx: false,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
        },
        SpmLinkFact {
            key: "feedfinder::FeedFinder".to_string(),
            archive_path: None,
            archive_digest: None,
            dynamic_framework_bundle: Some(transitive_dyn_fw_path),
            link_dynamic_framework: false,
            force_load: false,
            has_cxx: false,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
        },
        SpmLinkFact {
            key: "extra::StaticLeaf".to_string(),
            archive_path: Some(FileExistenceFact {
                path: PathBuf::from("/work/libStaticLeaf.a"),
                exists: true,
            }),
            archive_digest: None,
            dynamic_framework_bundle: None,
            link_dynamic_framework: false,
            force_load: true,
            has_cxx: false,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
        },
    ];
    let (link_flags, dep_link_flags, key_flags) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios18.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &spm_facts,
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc_facts,
    );
    assert!(
        key_flags.iter().any(|f| f == "--spm-dyn-fw-v1:Account"),
        "key_flags must include dynamic SPM product tag: {key_flags:?}"
    );
    let clang_args = build_link_clang_args_pure(&LinkClangArgsSpec {
        target: &target,
        is_debug: true,
        object_files: &[],
        spm_deps: &spm_facts,
        linked_deps: &[],
        link_flags: &link_flags,
        dep_link_flags: &dep_link_flags,
        output_path: Path::new("/work/App"),
        sim_ent_paths: None,
        llvm_lto: LlvmLtoMode::Off,
        lto_obj_path: None,
        lto_cache_dir: None,
    });
    let fw_pos = clang_args
        .windows(2)
        .position(|w| w[0] == "-framework" && w[1] == "Account")
        .expect("dynamic SPM product must link with -framework Account");
    let ar_pos = clang_args
        .iter()
        .position(|a| a.ends_with("libStaticLeaf.a"))
        .expect("static SPM dep must still link archive");
    assert!(
        fw_pos < ar_pos,
        "dynamic SPM -framework must precede static archives in clang argv: {clang_args:?}"
    );
    assert!(
        clang_args
            .windows(2)
            .any(|w| w[0] == "-F" && w[1] == "/work/PackageFrameworks"),
        "clang argv must include -F PackageFrameworks: {clang_args:?}"
    );
    assert!(
        !clang_args
            .windows(2)
            .any(|w| w[0] == "-framework" && w[1] == "FeedFinder"),
        "transitive-only dynamic SPM framework must NOT be passed as -framework FeedFinder: {clang_args:?}"
    );

    // Dynamic SPM product entry must never be force-loaded as a static archive.
    let dyn_art = BuiltDirectSpmTarget {
        key: "account::Account".into(),
        module_name: "Account".into(),
        archive_path: Some(PathBuf::from("/work/libAccount.a")),
        archive_digest: Some([1u8; 32]),
        swiftmodule_dir: None,
        swiftmodule_digest: None,
        abi_pruned: false,
        recompiled_this_build: false,
        public_headers_dir: None,
        modulemap_path: None,
        resource_bundle: None,
        resource_bundle_digest: String::new(),
        macro_plugins: Vec::new(),
        xcframeworks: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        has_cxx: false,
        has_objc: true,
        hot_entry: None,
        dynamic_framework_bundle: Some(dyn_fw_path),
        dynamic_framework_product_name: Some("Account".into()),
        dynamic_framework_digest: Some([2u8; 32]),
        dynamic_framework_transitive_only: false,
        dynamic_framework_is_promoted: false,
        compile_framework_dir: None,
    };
    assert!(
        !should_force_load_spm_archive(&dyn_art, false, None),
        "dynamic SPM product must not force-load its static archive"
    );
}
