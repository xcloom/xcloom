use super::*;
use crate::pbxproj_build::PbxSwiftPackageProductDep;
use crate::spm_graph::resolve::manifest_graph::ManifestTargetInfo;
use crate::spm_graph::{ResolvedSpmTarget, SpmScopedProduct, SpmTargetType};
use std::path::PathBuf;

fn mk_pbx_target(id: &str, name: &str, product_type: &str) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: id.into(),
        name: name.into(),
        product_name: name.into(),
        product_type: product_type.into(),
        ..Default::default()
    }
}

fn mk_spm_dep(prod: &str, pkg: &str) -> PbxSwiftPackageProductDep {
    PbxSwiftPackageProductDep {
        product_name: prod.into(),
        package_identity: Some(pkg.into()),
        package_dir: None,
        remote_url: None,
    }
}

fn add_target(
    g: &mut FullSpmGraph,
    pkg: &str,
    name: &str,
    deps: &[&str],
    prod_deps: &[(&str, &str)],
) {
    let key = format!("{pkg}::{name}");
    let mut dep_keys: Vec<String> = deps.iter().map(|d| d.to_string()).collect();
    let mut all_prod_deps: Vec<(String, String)> = Vec::new();
    let mut dyn_prod_deps: Vec<(String, String)> = Vec::new();
    for &(dp_pkg, dp_name) in prod_deps {
        let entry = (dp_pkg.to_ascii_lowercase(), dp_name.to_string());
        all_prod_deps.push(entry.clone());
        if let Some(p) = g.scoped_products.get(&entry) {
            if p.kind == SpmProductKind::Dynamic {
                dyn_prod_deps.push(entry);
            }
            for mk in &p.target_keys {
                if !dep_keys.contains(mk) {
                    dep_keys.push(mk.clone());
                }
            }
        }
    }
    if !all_prod_deps.is_empty() {
        g.target_product_deps.insert(key.clone(), all_prod_deps);
    }
    if !dyn_prod_deps.is_empty() {
        g.target_dynamic_product_deps
            .insert(key.clone(), dyn_prod_deps);
    }
    g.targets.insert(
        key.clone(),
        ResolvedSpmTarget {
            key,
            package_identity: pkg.into(),
            package_name: pkg.into(),
            package_root: PathBuf::from(format!("/virtual/{pkg}")),
            name: name.into(),
            module_name: name.into(),
            target_type: SpmTargetType::Regular,
            target_dir: PathBuf::from(format!("/virtual/{pkg}/Sources/{name}")),
            public_headers_dir: None,
            sources: Vec::new(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: dep_keys,
            has_unrepresented_host_deps: false,
            plugin_usages: Vec::new(),
            swift_language_mode: "5".into(),
            deployment_target: Some("16.0".into()),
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
        },
    );
}

fn add_product(
    g: &mut FullSpmGraph,
    pkg: &str,
    name: &str,
    kind: SpmProductKind,
    members: &[&str],
) {
    let mkeys: Vec<String> = members.iter().map(|m| format!("{pkg}::{m}")).collect();
    g.scoped_products.insert(
        (pkg.to_ascii_lowercase(), name.into()),
        SpmScopedProduct {
            package_identity: pkg.to_ascii_lowercase(),
            name: name.into(),
            kind,
            target_keys: mkeys,
        },
    );
}

#[test]
fn cf_string_hash_matches_xcode_27_2_golden_vectors() {
    // Verified directly against Xcode 27.2 (`27B52`) SwiftPM `computePackageProductFrameworkName`
    // across 14 real xcodebuild probes and 3 production corpus apps (`BookPlayer`, `HomeAssistant`,
    // `ownCloud`), plus edge lengths (`0`, `1..5`, `32`, `96`, `97`, `120`) and non-ASCII UTF-16.
    let expected = [
        ("Core", "Core_59974D35D_PackageProduct"),
        ("AutoLeaf", "AutoLeaf_-727AF4810DA30FE7_PackageProduct"),
        ("AutoMid", "AutoMid_301FC3FA8E5F7FBA_PackageProduct"),
        ("CoreRes", "CoreRes_3124C8E546834DBA_PackageProduct"),
        ("Combo", "Combo_B6EC0B7AE95_PackageProduct"),
        ("ObjCLog", "ObjCLog_374EB9E63CD83307_PackageProduct"),
        ("Get", "Get_1DD8E63B_PackageProduct"),
        ("JellyfinAPI", "JellyfinAPI_3E2ABED95919E622_PackageProduct"),
        (
            "URLQueryEncoder",
            "URLQueryEncoder_-74186ECE4B0F7628_PackageProduct",
        ),
        ("Alamofire", "Alamofire_-213FC01918BCE467_PackageProduct"),
        ("PocketSVG", "PocketSVG_-31497440E1660FA1_PackageProduct"),
        ("Down", "Down_5AAA85C5C_PackageProduct"),
        (
            "SFSafeSymbols",
            "SFSafeSymbols_-6BF6188966F59EF2_PackageProduct",
        ),
        (
            "KeychainAccess",
            "KeychainAccess_2B8FF55066FFBF8C_PackageProduct",
        ),
        ("SharedPush", "SharedPush_7C3B0FDD9F21C001_PackageProduct"),
    ];
    for (prod, fw) in expected {
        assert_eq!(
            compute_package_product_framework_name(prod),
            fw,
            "framework name mismatch for '{prod}'"
        );
    }

    // Boundary lengths (0, <=96, >96 three-window hash) and non-ASCII UTF-16 code units.
    assert_eq!(cf_string_hash_utf16(""), 0);
    assert_eq!(cf_string_hash_utf16("a"), 1062); // (1*257 + 97) + ((1*257+97)<<1) = 1062
    let s96 = "a".repeat(96);
    let s97 = "a".repeat(97);
    assert_ne!(cf_string_hash_utf16(&s96), cf_string_hash_utf16(&s97));
    assert_ne!(cf_string_hash_utf16("CaféΔ"), cf_string_hash_utf16("CafeD"));
}

#[test]
fn sanitize_spm_bundle_id_preserves_hyphens_and_dots() {
    assert_eq!(
        sanitize_spm_bundle_id_component("jellyfin-sdk-swift"),
        "jellyfin-sdk-swift"
    );
    assert_eq!(sanitize_spm_bundle_id_component("My Pkg_1!"), "My-Pkg-1-");
    assert_eq!(sanitize_spm_bundle_id_component(""), "package");
}

#[test]
fn basic_auto_diamond_promotes_product_with_hash_name() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "corepkg", "Core", &[], &[]);
    add_product(
        &mut g,
        "corepkg",
        "Core",
        SpmProductKind::Automatic,
        &["Core"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];

    let plan = plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator));
    let SpmPromotionPlan::Planned { promoted } = plan else {
        panic!("expected Planned, got {plan:?}");
    };
    assert_eq!(promoted.len(), 1);
    let u = &promoted[&DynamicSpmUnitKey::Product("corepkg".into(), "Core".into())];
    assert_eq!(u.framework_name, "Core_59974D35D_PackageProduct");
    assert_eq!(u.logical_name, "Core");
    assert_eq!(u.member_target_keys, vec!["corepkg::Core"]);
}

#[test]
fn transitive_auto_diamond_promotes_shared_leaf_only() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "leafpkg", "AutoLeaf", &[], &[]);
    add_product(
        &mut g,
        "leafpkg",
        "AutoLeaf",
        SpmProductKind::Automatic,
        &["AutoLeaf"],
    );
    add_target(
        &mut g,
        "leftpkg",
        "AutoLeft",
        &[],
        &[("leafpkg", "AutoLeaf")],
    );
    add_product(
        &mut g,
        "leftpkg",
        "AutoLeft",
        SpmProductKind::Automatic,
        &["AutoLeft"],
    );
    add_target(
        &mut g,
        "rightpkg",
        "AutoRight",
        &[],
        &[("leafpkg", "AutoLeaf")],
    );
    add_product(
        &mut g,
        "rightpkg",
        "AutoRight",
        SpmProductKind::Automatic,
        &["AutoRight"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("AutoRight", "rightpkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![mk_spm_dep("AutoLeft", "leftpkg")];

    let SpmPromotionPlan::Planned { promoted } =
        plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned");
    };
    let keys: Vec<_> = promoted.keys().cloned().collect();
    assert_eq!(
        keys,
        vec![DynamicSpmUnitKey::Product(
            "leafpkg".into(),
            "AutoLeaf".into()
        )]
    );
    assert_eq!(
        promoted[&keys[0]].framework_name,
        "AutoLeaf_-727AF4810DA30FE7_PackageProduct"
    );
}

#[test]
fn bookplayer_multi_hop_chain_promotes_both_mid_and_leaf() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "leafpkg", "AutoLeaf", &[], &[]);
    add_product(
        &mut g,
        "leafpkg",
        "AutoLeaf",
        SpmProductKind::Automatic,
        &["AutoLeaf"],
    );
    add_target(&mut g, "midpkg", "AutoMid", &[], &[("leafpkg", "AutoLeaf")]);
    add_product(
        &mut g,
        "midpkg",
        "AutoMid",
        SpmProductKind::Automatic,
        &["AutoMid"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("AutoMid", "midpkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![mk_spm_dep("AutoMid", "midpkg")];

    let SpmPromotionPlan::Planned { promoted } =
        plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned");
    };
    assert_eq!(promoted.len(), 2);
    assert_eq!(
        promoted[&DynamicSpmUnitKey::Product("midpkg".into(), "AutoMid".into())].framework_name,
        "AutoMid_301FC3FA8E5F7FBA_PackageProduct"
    );
    assert_eq!(
        promoted[&DynamicSpmUnitKey::Product("leafpkg".into(), "AutoLeaf".into())].framework_name,
        "AutoLeaf_-727AF4810DA30FE7_PackageProduct"
    );
}

#[test]
fn explicit_static_diamond_fails_closed_unless_diagnostic_disabled() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "spkg", "Helper", &[], &[]);
    add_target(&mut g, "spkg", "ExplicitStatic", &["spkg::Helper"], &[]);
    add_product(
        &mut g,
        "spkg",
        "ExplicitStatic",
        SpmProductKind::Static,
        &["ExplicitStatic"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("ExplicitStatic", "spkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![mk_spm_dep("ExplicitStatic", "spkg")];

    match plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator)) {
        SpmPromotionPlan::Unsupported(msg) => {
            assert!(
                msg.contains("same-process duplicate static SwiftPM product 'ExplicitStatic'")
                    && msg.contains("App")
                    && msg.contains("Kit"),
                "unexpected explicit static error: {msg}"
            );
        }
        other => panic!("explicit .static diamond must fail closed, got {other:?}"),
    }

    // With DISABLE_DIAMOND_PROBLEM_DIAGNOSTIC=YES, neither ExplicitStatic nor its folded Helper
    // is promoted or rejected (matches Xcode Probe 3b).
    app.build_settings
        .insert("DISABLE_DIAMOND_PROBLEM_DIAGNOSTIC".into(), "YES".into());
    assert_eq!(
        plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator)),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        }
    );
}

#[test]
fn shared_internal_module_promotes_without_hash_suffix_even_with_unused_static_product() {
    // Covers Probes 4, 11, and 14: ProdA(ModA -> SharedMod), ProdB(ModB -> SharedMod), plus an
    // unused explicit `.static` product `SharedMod` in the same package.
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "multipkg", "SharedMod", &[], &[]);
    add_target(&mut g, "multipkg", "ModA", &["multipkg::SharedMod"], &[]);
    add_target(&mut g, "multipkg", "ModB", &["multipkg::SharedMod"], &[]);
    add_product(
        &mut g,
        "multipkg",
        "SharedMod",
        SpmProductKind::Static,
        &["SharedMod"],
    );
    add_product(
        &mut g,
        "multipkg",
        "ProdA",
        SpmProductKind::Automatic,
        &["ModA"],
    );
    add_product(
        &mut g,
        "multipkg",
        "ProdB",
        SpmProductKind::Automatic,
        &["ModB"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("ProdB", "multipkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![mk_spm_dep("ProdA", "multipkg")];

    let SpmPromotionPlan::Planned { promoted } =
        plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned for internal SharedMod diamond");
    };
    assert_eq!(promoted.len(), 1);
    let u = &promoted[&DynamicSpmUnitKey::Module("multipkg::SharedMod".into())];
    assert_eq!(u.framework_name, "SharedMod");
    assert_eq!(u.logical_name, "SharedMod");
    assert_eq!(u.member_target_keys, vec!["multipkg::SharedMod"]);
}

#[test]
fn separate_processes_and_static_xcode_libs_do_not_promote() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "corepkg", "Core", &[], &[]);
    add_product(
        &mut g,
        "corepkg",
        "Core",
        SpmProductKind::Automatic,
        &["Core"],
    );

    // Probe 5b: App + ShareExt.appex (separate processes, no shared dynamic framework).
    let mut ext = mk_pbx_target("EXT", "ShareExt", "com.apple.product-type.app-extension");
    ext.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["EXT".into()];
    app.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    assert_eq!(
        plan_spm_dynamic_promotions(&g, &[&ext, &app], Some(ApplePlatform::IosSimulator)),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        }
    );

    // Probe 7: App + Xcode static library + static framework (`MACH_O_TYPE = staticlib`).
    let mut slib = mk_pbx_target("SLIB", "StaticLib", "com.apple.product-type.library.static");
    slib.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    let mut sfw = mk_pbx_target("SFW", "StaticFw", "com.apple.product-type.framework");
    sfw.build_settings
        .insert("MACH_O_TYPE".into(), "staticlib".into());
    sfw.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    let mut app2 = mk_pbx_target("APP2", "App", "com.apple.product-type.application");
    app2.dependency_target_ids = vec!["SLIB".into(), "SFW".into()];
    app2.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    assert_eq!(
        plan_spm_dynamic_promotions(&g, &[&slib, &sfw, &app2], Some(ApplePlatform::IosSimulator)),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        }
    );
}

#[test]
fn explicit_dynamic_plus_auto_leaf_promotes_leaf_and_folded_c_helper_stays_static() {
    // Probe 9: App links ExplicitDyn (type: .dynamic -> AutoLeaf) + AutoLeaf (automatic).
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "leafpkg", "CHelper", &[], &[]);
    add_target(&mut g, "leafpkg", "AutoLeaf", &["leafpkg::CHelper"], &[]);
    add_product(
        &mut g,
        "leafpkg",
        "AutoLeaf",
        SpmProductKind::Automatic,
        &["AutoLeaf"],
    );
    add_target(
        &mut g,
        "dynpkg",
        "ExplicitDyn",
        &[],
        &[("leafpkg", "AutoLeaf")],
    );
    add_product(
        &mut g,
        "dynpkg",
        "ExplicitDyn",
        SpmProductKind::Dynamic,
        &["ExplicitDyn"],
    );

    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.swift_package_products = vec![
        mk_spm_dep("ExplicitDyn", "dynpkg"),
        mk_spm_dep("AutoLeaf", "leafpkg"),
    ];

    let SpmPromotionPlan::Planned { promoted } =
        plan_spm_dynamic_promotions(&g, &[&app], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned for Probe 9 + folded CHelper");
    };
    // Only AutoLeaf promoted; CHelper stays folded inside AutoLeaf_*_PackageProduct.
    assert_eq!(promoted.len(), 1);
    assert!(promoted.contains_key(&DynamicSpmUnitKey::Product(
        "leafpkg".into(),
        "AutoLeaf".into()
    )));
}

#[test]
fn active_explicit_dynamic_owner_collision_and_macos_layout_fail_closed() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "sharedpkg", "Core", &[], &[]);
    add_product(
        &mut g,
        "sharedpkg",
        "Core",
        SpmProductKind::Automatic,
        &["Core"],
    );
    add_product(
        &mut g,
        "sharedpkg",
        "CoreDyn",
        SpmProductKind::Dynamic,
        &["Core"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("Core", "sharedpkg")];
    let mut app_dyn = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app_dyn.dependency_target_ids = vec!["KIT".into()];
    app_dyn.swift_package_products = vec![mk_spm_dep("CoreDyn", "sharedpkg")];

    match plan_spm_dynamic_promotions(&g, &[&kit, &app_dyn], Some(ApplePlatform::IosSimulator)) {
        SpmPromotionPlan::Unsupported(msg) => {
            assert!(
                msg.contains("same-process duplicate static SwiftPM target 'sharedpkg::Core'")
                    && msg.contains("CoreDyn.framework")
                    && msg.contains("Kit"),
                "unexpected explicit dynamic owner collision msg: {msg}"
            );
        }
        other => panic!("expected Unsupported on explicit dynamic owner collision, got {other:?}"),
    }

    // macOS fails closed when promotion is needed (Versions/A layout unsupported).
    let mut app_auto = mk_pbx_target("APP_M", "App", "com.apple.product-type.application");
    app_auto.dependency_target_ids = vec!["KIT".into()];
    app_auto.swift_package_products = vec![mk_spm_dep("Core", "sharedpkg")];
    match plan_spm_dynamic_promotions(&g, &[&kit, &app_auto], Some(ApplePlatform::MacOs)) {
        SpmPromotionPlan::Unsupported(msg) => {
            assert!(msg.contains("Versions/A"), "unexpected macOS msg: {msg}");
        }
        other => panic!("expected macOS Unsupported, got {other:?}"),
    }
}

#[test]
fn binary_target_only_automatic_product_is_not_promoted() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "oggpkg", "ogg", &[], &[]);
    g.targets.get_mut("oggpkg::ogg").unwrap().target_type = SpmTargetType::Binary;
    add_product(&mut g, "oggpkg", "ogg", SpmProductKind::Automatic, &["ogg"]);
    add_target(&mut g, "netpkg", "Alamofire", &[], &[]);
    add_product(
        &mut g,
        "netpkg",
        "Alamofire",
        SpmProductKind::Automatic,
        &["Alamofire"],
    );

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![
        mk_spm_dep("ogg", "oggpkg"),
        mk_spm_dep("Alamofire", "netpkg"),
    ];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![
        mk_spm_dep("ogg", "oggpkg"),
        mk_spm_dep("Alamofire", "netpkg"),
    ];

    let SpmPromotionPlan::Planned { promoted } =
        plan_spm_dynamic_promotions(&g, &[&kit, &app], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned when automatic product wraps only a binaryTarget");
    };
    assert_eq!(promoted.len(), 1);
    assert!(
        !promoted.contains_key(&DynamicSpmUnitKey::Product("oggpkg".into(), "ogg".into())),
        "binaryTarget-only automatic product 'ogg' must not be promoted"
    );
    assert!(promoted.contains_key(&DynamicSpmUnitKey::Product(
        "netpkg".into(),
        "Alamofire".into()
    )));

    // Verify identical behavior on preflight `ManifestPromotionView`.
    let ogg_dir = PathBuf::from("/virtual/oggpkg");
    let net_dir = PathBuf::from("/virtual/netpkg");
    let mut ogg_mg = ParsedManifestGraph {
        package_name_ident: Some("oggpkg".into()),
        ..Default::default()
    };
    ogg_mg.products.insert("ogg".into(), vec!["ogg".into()]);
    ogg_mg.targets.insert(
        "ogg".into(),
        ManifestTargetInfo {
            paths: Default::default(),
            name: "ogg".into(),
            kind: ManifestTargetKind::Binary,
            custom_path: Some("ogg.xcframework".into()),
            local_binary_path: Some("ogg.xcframework".into()),
            deps: Vec::new(),
            plugin_usages: Vec::new(),
        },
    );
    let mut net_mg = ParsedManifestGraph {
        package_name_ident: Some("netpkg".into()),
        ..Default::default()
    };
    net_mg
        .products
        .insert("Alamofire".into(), vec!["Alamofire".into()]);
    net_mg.targets.insert(
        "Alamofire".into(),
        ManifestTargetInfo {
            paths: Default::default(),
            name: "Alamofire".into(),
            kind: ManifestTargetKind::Regular,
            custom_path: None,
            local_binary_path: None,
            deps: Vec::new(),
            plugin_usages: Vec::new(),
        },
    );
    let mut catalog = PackageProductCatalog::for_standalone(Path::new("/virtual"), &[], false);
    catalog
        .local_by_ident
        .insert("oggpkg".into(), ogg_dir.clone());
    catalog
        .local_by_ident
        .insert("netpkg".into(), net_dir.clone());
    let mut cache = BTreeMap::new();
    cache.insert(ogg_dir, Some(ogg_mg));
    cache.insert(net_dir, Some(net_mg));
    let SpmPromotionPlan::Planned {
        promoted: preflight_promoted,
    } = plan_spm_dynamic_promotions(
        &ManifestPromotionView::new(&catalog, &cache),
        &[&kit, &app],
        Some(ApplePlatform::IosSimulator),
    )
    else {
        panic!("expected preflight Planned for binaryTarget-only product");
    };
    assert_eq!(preflight_promoted, promoted);
}

#[test]
fn hakit_product_collapses_to_module_framework_across_shapes() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "netpkg", "Alamofire", &[], &[]);
    add_product(
        &mut g,
        "netpkg",
        "Alamofire",
        SpmProductKind::Automatic,
        &["Alamofire"],
    );
    add_target(&mut g, "hakit", "HAKit", &[], &[("netpkg", "Alamofire")]);
    add_target(&mut g, "hakit", "HAKit+PromiseKit", &["hakit::HAKit"], &[]);
    add_product(
        &mut g,
        "hakit",
        "HAKit",
        SpmProductKind::Automatic,
        &["HAKit"],
    );
    add_product(
        &mut g,
        "hakit",
        "HAKit+PromiseKit",
        SpmProductKind::Automatic,
        &["HAKit+PromiseKit"],
    );

    // Shape A6 (Home Assistant): App=[HAKit, Alamofire], Kit1=[HAKit], Kit2=[HAKit+PromiseKit].
    // `HAKit` product collapses into `Module("hakit::HAKit")` (`HAKit.framework`), and transitive
    // `Alamofire` still promotes as `Alamofire_*_PackageProduct.framework`.
    let mut kit1 = mk_pbx_target("KIT1", "Kit1", "com.apple.product-type.framework");
    kit1.swift_package_products = vec![mk_spm_dep("HAKit", "hakit")];
    let mut kit2 = mk_pbx_target("KIT2", "Kit2", "com.apple.product-type.framework");
    kit2.swift_package_products = vec![mk_spm_dep("HAKit+PromiseKit", "hakit")];
    let mut app6 = mk_pbx_target("APP6", "App", "com.apple.product-type.application");
    app6.dependency_target_ids = vec!["KIT1".into(), "KIT2".into()];
    app6.swift_package_products = vec![
        mk_spm_dep("HAKit", "hakit"),
        mk_spm_dep("Alamofire", "netpkg"),
    ];

    let SpmPromotionPlan::Planned { promoted: p6 } = plan_spm_dynamic_promotions(
        &g,
        &[&kit1, &kit2, &app6],
        Some(ApplePlatform::IosSimulator),
    ) else {
        panic!("expected Planned for Home Assistant A6 shape");
    };
    assert_eq!(p6.len(), 2, "got {p6:?}");
    assert!(
        !p6.contains_key(&DynamicSpmUnitKey::Product("hakit".into(), "HAKit".into())),
        "Product(hakit, HAKit) must collapse into Module(hakit::HAKit)"
    );
    let ha_mod = &p6[&DynamicSpmUnitKey::Module("hakit::HAKit".into())];
    assert_eq!(ha_mod.framework_name, "HAKit");
    assert!(p6.contains_key(&DynamicSpmUnitKey::Product(
        "netpkg".into(),
        "Alamofire".into()
    )));

    // Shape A7: App=[HAKit, HAKit+PromiseKit], Kit1=[HAKit], Kit2=[HAKit+PromiseKit].
    // Promotes `HAKit.framework` + `HAKit+PromiseKit_305277D86F232EF3_PackageProduct.framework`
    // + transitive `Alamofire_*_PackageProduct.framework` (matching Xcode's simultaneous chain promotion).
    let mut app7 = mk_pbx_target("APP7", "App", "com.apple.product-type.application");
    app7.dependency_target_ids = vec!["KIT1".into(), "KIT2".into()];
    app7.swift_package_products = vec![
        mk_spm_dep("HAKit", "hakit"),
        mk_spm_dep("HAKit+PromiseKit", "hakit"),
    ];
    let SpmPromotionPlan::Planned { promoted: p7 } = plan_spm_dynamic_promotions(
        &g,
        &[&kit1, &kit2, &app7],
        Some(ApplePlatform::IosSimulator),
    ) else {
        panic!("expected Planned for A7 shape");
    };
    assert_eq!(p7.len(), 3, "got {p7:?}");
    assert!(
        !p7.contains_key(&DynamicSpmUnitKey::Product("hakit".into(), "HAKit".into())),
        "Product(hakit, HAKit) must collapse into Module(hakit::HAKit)"
    );
    assert_eq!(
        p7[&DynamicSpmUnitKey::Module("hakit::HAKit".into())].framework_name,
        "HAKit"
    );
    assert_eq!(
        p7[&DynamicSpmUnitKey::Product("hakit".into(), "HAKit+PromiseKit".into())].framework_name,
        "HAKit+PromiseKit_305277D86F232EF3_PackageProduct"
    );
    assert!(p7.contains_key(&DynamicSpmUnitKey::Product(
        "netpkg".into(),
        "Alamofire".into()
    )));

    // Multi-target automatic product `[A, B]` partially split when sibling product `Other` depends
    // directly on `A`: `Product("multi", "Bundle")` keeps `[B]` while `Module("multi::A")` owns `[A]`.
    let mut mg = FullSpmGraph::default();
    add_target(&mut mg, "multi", "A", &[], &[]);
    add_target(&mut mg, "multi", "B", &["multi::A"], &[]);
    add_target(&mut mg, "multi", "Other", &["multi::A"], &[]);
    add_product(
        &mut mg,
        "multi",
        "Bundle",
        SpmProductKind::Automatic,
        &["A", "B"],
    );
    add_product(
        &mut mg,
        "multi",
        "Other",
        SpmProductKind::Automatic,
        &["Other"],
    );
    let mut mk1 = mk_pbx_target("MK1", "K1", "com.apple.product-type.framework");
    mk1.swift_package_products = vec![mk_spm_dep("Bundle", "multi")];
    let mut mk2 = mk_pbx_target("MK2", "K2", "com.apple.product-type.framework");
    mk2.swift_package_products = vec![mk_spm_dep("Other", "multi")];
    let mut mapp = mk_pbx_target("MAPP", "App", "com.apple.product-type.application");
    mapp.dependency_target_ids = vec!["MK1".into(), "MK2".into()];
    mapp.swift_package_products = vec![mk_spm_dep("Bundle", "multi")];

    let SpmPromotionPlan::Planned { promoted: pm } =
        plan_spm_dynamic_promotions(&mg, &[&mk1, &mk2, &mapp], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned for partial multi-target collapse");
    };
    assert_eq!(pm.len(), 2, "got {pm:?}");
    assert_eq!(
        pm[&DynamicSpmUnitKey::Module("multi::A".into())].member_target_keys,
        vec!["multi::A".to_string()]
    );
    assert_eq!(
        pm[&DynamicSpmUnitKey::Product("multi".into(), "Bundle".into())].member_target_keys,
        vec!["multi::B".to_string()]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn cf_string_hash_matches_real_corefoundation_cfhash_across_boundaries_and_surrogates() {
    use std::ffi::c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCharacters(
            alloc: *const c_void,
            chars: *const u16,
            num_chars: isize,
        ) -> *const c_void;
        fn CFHash(cf: *const c_void) -> usize;
        fn CFRelease(cf: *const c_void);
    }

    fn real_cf_hash_utf16(s: &str) -> i64 {
        let units: Vec<u16> = s.encode_utf16().collect();
        // SAFETY: `units` stays alive for the duration of `CFStringCreateWithCharacters`, which
        // copies the UTF-16 buffer into a newly allocated CFString that we immediately release.
        unsafe {
            let cf = CFStringCreateWithCharacters(
                std::ptr::null(),
                units.as_ptr(),
                units.len() as isize,
            );
            assert!(!cf.is_null(), "CFStringCreateWithCharacters returned null");
            let h = CFHash(cf);
            CFRelease(cf);
            h as i64
        }
    }

    let mut samples: Vec<String> = vec![
        String::new(),
        "Core".into(),
        "AutoLeaf".into(),
        "URLQueryEncoder".into(),
        "SFSafeSymbols".into(),
        "CaféΔ".into(),
        "\u{65E5}\u{672C}\u{8A9E}\u{30D5}\u{30EC}\u{30FC}\u{30E0}\u{30EF}\u{30FC}\u{30AF}".into(),
        "🚀SwiftPM🔥".into(),
        "𐐷𐐷𐐷".into(),
    ];
    // Exhaustively check every length 0..=140 plus 200 and 300 (crossing the 96 UTF-16 boundary).
    for len in 0..=140usize {
        let ascii: String = (0..len)
            .map(|i| char::from(b'a' + ((i * 7 + 3) % 26) as u8))
            .collect();
        samples.push(ascii);
    }
    for len in [95usize, 96, 97, 98, 128, 200, 300] {
        // Non-BMP surrogate-pair rich strings so UTF-16 length > 96 and surrogates straddle window
        // boundaries (0..32, mid..mid+32, len-32..len).
        let mut s = String::new();
        for i in 0..len {
            if i % 3 == 0 {
                s.push(char::from_u32(0x1F600 + (i as u32 % 48)).unwrap());
            } else if i % 3 == 1 {
                s.push(char::from_u32(0x03B1 + (i as u32 % 24)).unwrap());
            } else {
                s.push(char::from(b'A' + (i % 26) as u8));
            }
        }
        samples.push(s);
    }

    for s in &samples {
        let actual = cf_string_hash_utf16(s);
        let expected = real_cf_hash_utf16(s);
        assert_eq!(
            actual,
            expected,
            "cf_string_hash_utf16 mismatch against CoreFoundation CFHash for utf16_len={} {:?}",
            s.encode_utf16().count(),
            s
        );
    }
}

#[test]
fn consumer_keying_uses_target_id_not_name_and_max_iters_exhaustion_fails_closed() {
    let mut g = FullSpmGraph::default();
    add_target(&mut g, "corepkg", "Core", &[], &[]);
    add_product(
        &mut g,
        "corepkg",
        "Core",
        SpmProductKind::Automatic,
        &["Core"],
    );

    // Two distinct Xcode framework targets sharing the same `name` ("SharedKit") but distinct IDs
    // must NOT be collapsed into one consumer (would silently miss the diamond!).
    let mut kit_a = mk_pbx_target(
        "SUBPROJ_A_KIT",
        "SharedKit",
        "com.apple.product-type.framework",
    );
    kit_a.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    let mut kit_b = mk_pbx_target(
        "SUBPROJ_B_KIT",
        "SharedKit",
        "com.apple.product-type.framework",
    );
    kit_b.swift_package_products = vec![mk_spm_dep("Core", "corepkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["SUBPROJ_A_KIT".into(), "SUBPROJ_B_KIT".into()];

    let SpmPromotionPlan::Planned { promoted } = plan_spm_dynamic_promotions(
        &g,
        &[&kit_a, &kit_b, &app],
        Some(ApplePlatform::IosSimulator),
    ) else {
        panic!("expected Planned for same-named distinct-ID framework diamond");
    };
    assert!(
        promoted.contains_key(&DynamicSpmUnitKey::Product("corepkg".into(), "Core".into())),
        "distinct target IDs with identical names must still trigger diamond promotion"
    );

    // Exhausting `max_iters` before convergence MUST return `Unsupported` (never unconverged `Planned`).
    match plan_spm_dynamic_promotions_with_max_iters(
        &g,
        &[&kit_a, &kit_b, &app],
        Some(ApplePlatform::IosSimulator),
        1,
    ) {
        SpmPromotionPlan::Unsupported(msg) => {
            assert!(
                msg.contains("did not converge within 1 iterations"),
                "unexpected non-convergence error: {msg}"
            );
        }
        other => panic!("expected Unsupported on max_iters exhaustion, got {other:?}"),
    }
}

/// Build both a [`FullSpmGraph`] and a preflight `(PackageProductCatalog, cache)` from one shared
/// package/product/target fixture so dual-view parity tests guarantee zero drift.
struct DualViewFixture {
    full: FullSpmGraph,
    catalog: PackageProductCatalog,
    cache: BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
}

impl DualViewFixture {
    fn new() -> Self {
        Self {
            full: FullSpmGraph::default(),
            catalog: PackageProductCatalog::for_standalone(Path::new("/virtual"), &[], false),
            cache: BTreeMap::new(),
        }
    }

    fn add_package_from_dump(
        &mut self,
        ident: &str,
        dump: &serde_json::Value,
        platform: ApplePlatform,
        is_debug: bool,
    ) {
        let dir = PathBuf::from(format!("/virtual/{ident}"));
        self.catalog
            .local_by_ident
            .insert(ident.into(), dir.clone());
        let mg =
            crate::spm_graph::resolve::manifest_graph::parse_declarative_json_to_graph_with_config(
                dump,
                &dir,
                Some(platform),
                Some(is_debug),
            );
        // Mirror `FullSpmGraph` loading from the exact same `dump` JSON and `is_spm_condition_active`.
        let default_traits = crate::spm_graph::graph::parse_default_traits(dump);
        if let Some(prods) = dump.get("products").and_then(|v| v.as_array()) {
            for p in prods {
                let Some(pname) = p.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let kind = match p
                    .get("type")
                    .and_then(|t| t.get("library"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                {
                    Some("dynamic") => SpmProductKind::Dynamic,
                    Some("static") => SpmProductKind::Static,
                    _ => SpmProductKind::Automatic,
                };
                let members: Vec<&str> = p
                    .get("targets")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                add_product(&mut self.full, ident, pname, kind, &members);
                let mkeys: Vec<String> = members.iter().map(|m| format!("{ident}::{m}")).collect();
                self.full
                    .products_by_name
                    .entry(pname.into())
                    .or_insert(mkeys);
            }
        }
        if let Some(targets) = dump.get("targets").and_then(|v| v.as_array()) {
            for t in targets {
                let Some(tname) = t.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let mut direct_deps: Vec<String> = Vec::new();
                let mut prod_deps: Vec<(String, String)> = Vec::new();
                if let Some(deps) = t.get("dependencies").and_then(|v| v.as_array()) {
                    for d in deps {
                        if let Some(arr) = d.get("target").and_then(|v| v.as_array()) {
                            if !crate::spm_graph::graph::is_spm_condition_active_opt(
                                arr.get(1),
                                Some(platform),
                                Some(is_debug),
                                Some(&default_traits),
                            ) {
                                continue;
                            }
                            if let Some(dn) = arr.first().and_then(|v| v.as_str()) {
                                direct_deps.push(format!("{ident}::{dn}"));
                            }
                        } else if let Some(arr) = d.get("product").and_then(|v| v.as_array()) {
                            if !crate::spm_graph::graph::is_spm_condition_active_opt(
                                arr.get(3),
                                Some(platform),
                                Some(is_debug),
                                Some(&default_traits),
                            ) {
                                continue;
                            }
                            if let (Some(pn), Some(pk)) = (
                                arr.first().and_then(|v| v.as_str()),
                                arr.get(1).and_then(|v| v.as_str()),
                            ) {
                                prod_deps.push((pk.to_ascii_lowercase(), pn.to_string()));
                            }
                        }
                    }
                }
                let dep_refs: Vec<&str> = direct_deps.iter().map(String::as_str).collect();
                let prod_refs: Vec<(&str, &str)> = prod_deps
                    .iter()
                    .map(|(a, b)| (a.as_str(), b.as_str()))
                    .collect();
                add_target(&mut self.full, ident, tname, &dep_refs, &prod_refs);
            }
        }
        self.cache.insert(dir, Some(mg));
    }

    fn assert_views_agree(
        &self,
        targets: &[&ResolvedPbxTarget],
        platform: Option<ApplePlatform>,
    ) -> SpmPromotionPlan {
        let full_plan = plan_spm_dynamic_promotions(&self.full, targets, platform);
        let preflight_plan = plan_spm_dynamic_promotions(
            &ManifestPromotionView::new(&self.catalog, &self.cache),
            targets,
            platform,
        );
        assert_eq!(
            preflight_plan, full_plan,
            "ManifestPromotionView and FullSpmGraph must agree identically"
        );
        full_plan
    }
}

#[test]
fn dual_view_parity_across_debug_release_conditions_multi_target_no_hint_and_multi_platform() {
    // 1. Debug vs Release `.when(configuration: .debug)` conditional diamond:
    //    `Mid` depends on `Leaf` ONLY when `configuration == debug`.
    let leaf_dump = serde_json::json!({
        "name": "leafpkg",
        "products": [{"name": "Leaf", "type": {"library": ["automatic"]}, "targets": ["Leaf"]}],
        "targets": [{"name": "Leaf", "type": "regular", "dependencies": []}]
    });
    let mid_dump = serde_json::json!({
        "name": "midpkg",
        "dependencies": [{"fileSystem": [{"identity": "leafpkg", "path": "../leafpkg"}]}],
        "products": [{"name": "Mid", "type": {"library": ["automatic"]}, "targets": ["Mid"]}],
        "targets": [{
            "name": "Mid",
            "type": "regular",
            "dependencies": [
                {"product": ["Leaf", "leafpkg", null, {"config": "debug"}]}
            ]
        }]
    });

    let mut kit = mk_pbx_target("KIT", "Kit", "com.apple.product-type.framework");
    kit.swift_package_products = vec![mk_spm_dep("Mid", "midpkg")];
    let mut app = mk_pbx_target("APP", "App", "com.apple.product-type.application");
    app.dependency_target_ids = vec!["KIT".into()];
    app.swift_package_products = vec![mk_spm_dep("Leaf", "leafpkg")];

    // Debug: Mid -> Leaf active => diamond on Leaf -> promotes Leaf in BOTH views.
    let mut dbg_fx = DualViewFixture::new();
    dbg_fx.add_package_from_dump("leafpkg", &leaf_dump, ApplePlatform::IosSimulator, true);
    dbg_fx.add_package_from_dump("midpkg", &mid_dump, ApplePlatform::IosSimulator, true);
    let SpmPromotionPlan::Planned { promoted: dbg_p } =
        dbg_fx.assert_views_agree(&[&kit, &app], Some(ApplePlatform::IosSimulator))
    else {
        panic!("expected Planned in Debug");
    };
    assert_eq!(dbg_p.len(), 1);
    assert!(dbg_p.contains_key(&DynamicSpmUnitKey::Product("leafpkg".into(), "Leaf".into())));

    // Release: Mid -> Leaf inactive => NO diamond, ZERO promotions in BOTH views.
    let mut rel_fx = DualViewFixture::new();
    rel_fx.add_package_from_dump("leafpkg", &leaf_dump, ApplePlatform::IosSimulator, false);
    rel_fx.add_package_from_dump("midpkg", &mid_dump, ApplePlatform::IosSimulator, false);
    assert_eq!(
        rel_fx.assert_views_agree(&[&kit, &app], Some(ApplePlatform::IosSimulator)),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        }
    );

    // 2. Multi-target package (`HAKit` + `HAKit+PromiseKit`) + no-hint product lookup +
    //    bare-target non-synthesis in `get_product` + iOS + watchOS multi-platform roots.
    let multi_dump = serde_json::json!({
        "name": "hakit",
        "products": [
            {"name": "HAKit", "type": {"library": ["automatic"]}, "targets": ["HAKit"]},
            {"name": "HAKit+PromiseKit", "type": {"library": ["automatic"]}, "targets": ["HAKit+PromiseKit"]}
        ],
        "targets": [
            {"name": "InternalBareOnly", "type": "regular", "dependencies": []},
            {"name": "HAKit", "type": "regular", "dependencies": [{"target": ["InternalBareOnly", null]}]},
            {"name": "HAKit+PromiseKit", "type": "regular", "dependencies": [{"target": ["HAKit", null]}]}
        ]
    });
    let mut m_fx = DualViewFixture::new();
    m_fx.add_package_from_dump("hakit", &multi_dump, ApplePlatform::IosSimulator, true);

    // Verify `ManifestPromotionView::get_product` does NOT synthesize a bare target name as a product.
    let mview = ManifestPromotionView::new(&m_fx.catalog, &m_fx.cache);
    assert!(
        mview.get_product("hakit", "InternalBareOnly").is_none(),
        "ManifestPromotionView::get_product must match FullSpmGraph and not synthesize bare targets"
    );
    assert!(m_fx.full.get_product("hakit", "InternalBareOnly").is_none());

    // No-hint product deps (`package_identity: None, package_dir: None`) across iOS App + watchOS App.
    let no_hint = |prod: &str| PbxSwiftPackageProductDep {
        product_name: prod.into(),
        package_identity: None,
        package_dir: None,
        remote_url: None,
    };
    let mut ios_kit1 = mk_pbx_target("IOS_K1", "IosKit1", "com.apple.product-type.framework");
    ios_kit1.swift_package_products = vec![no_hint("HAKit")];
    let mut ios_kit2 = mk_pbx_target("IOS_K2", "IosKit2", "com.apple.product-type.framework");
    ios_kit2.swift_package_products = vec![no_hint("HAKit+PromiseKit")];
    let mut ios_app = mk_pbx_target("IOS_APP", "IosApp", "com.apple.product-type.application");
    ios_app.dependency_target_ids = vec!["IOS_K1".into(), "IOS_K2".into()];
    ios_app.swift_package_products = vec![no_hint("HAKit")];

    let watch_dump = serde_json::json!({
        "name": "watchpkg",
        "products": [{"name": "WatchCore", "type": {"library": ["automatic"]}, "targets": ["WatchCore"]}],
        "targets": [{"name": "WatchCore", "type": "regular", "dependencies": []}]
    });
    m_fx.add_package_from_dump("watchpkg", &watch_dump, ApplePlatform::WatchOs, true);

    let mut watch_kit = mk_pbx_target("WATCH_K", "WatchKit", "com.apple.product-type.framework");
    watch_kit.swift_package_products = vec![no_hint("WatchCore")];
    let mut watch_app = mk_pbx_target(
        "WATCH_APP",
        "WatchApp",
        "com.apple.product-type.application",
    );
    watch_app.dependency_target_ids = vec!["WATCH_K".into()];
    watch_app.swift_package_products = vec![no_hint("WatchCore")];

    let SpmPromotionPlan::Planned { promoted: mp } = m_fx.assert_views_agree(
        &[&ios_kit1, &ios_kit2, &ios_app, &watch_kit, &watch_app],
        Some(ApplePlatform::IosSimulator),
    ) else {
        panic!("expected Planned for iOS + watchOS multi-platform promotion");
    };
    // iOS root collapses `HAKit` product -> `Module("hakit::HAKit")` (+ transitive `InternalBareOnly`
    // in simultaneous Phase B, matching Xcode 27.2), while watchOS root independently promotes
    // `Product("watchpkg", "WatchCore")` — both views agree 100%.
    assert_eq!(mp.len(), 3, "got {mp:?}");
    assert_eq!(
        mp[&DynamicSpmUnitKey::Module("hakit::HAKit".into())].framework_name,
        "HAKit"
    );
    assert_eq!(
        mp[&DynamicSpmUnitKey::Module("hakit::InternalBareOnly".into())].framework_name,
        "InternalBareOnly"
    );
    assert!(
        mp.contains_key(&DynamicSpmUnitKey::Product(
            "watchpkg".into(),
            "WatchCore".into()
        )),
        "watchOS process root must independently promote WatchCore"
    );

    // macOS fails closed identically across BOTH views.
    match m_fx.assert_views_agree(
        &[&ios_kit1, &ios_kit2, &ios_app],
        Some(ApplePlatform::MacOs),
    ) {
        SpmPromotionPlan::Unsupported(msg) => assert!(msg.contains("Versions/A"), "{msg}"),
        other => panic!("expected macOS Unsupported in both views, got {other:?}"),
    }
}

#[test]
fn preflight_falls_back_cleanly_when_promoted_or_dynamic_spm_target_imports_appintents() {
    use crate::direct_macos::{preflight_direct_macos_eligibility, DirectAutoPreflight};
    use crate::pbxproj_build::LinuxProjectKind;

    let write_diamond_repo = |root: &Path, product_type: &str, leaf_swift: &str| {
        let pkg = root.join("Packages/SharedPkg");
        std::fs::create_dir_all(pkg.join("Sources/SharedCore")).unwrap();
        std::fs::create_dir_all(pkg.join("Sources/SharedLeaf")).unwrap();
        std::fs::create_dir_all(root.join("Kit")).unwrap();
        std::fs::create_dir_all(root.join("App")).unwrap();
        std::fs::write(
            pkg.join("Package.swift"),
            format!(
                r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SharedPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "SharedCore", {product_type}targets: ["SharedCore"]),
    ],
    targets: [
        .target(name: "SharedLeaf"),
        .target(name: "SharedCore", dependencies: ["SharedLeaf"]),
    ]
)
"#
            ),
        )
        .unwrap();
        std::fs::write(
            pkg.join("Sources/SharedCore/Core.swift"),
            "import SharedLeaf\npublic let coreVal = leafVal\n",
        )
        .unwrap();
        std::fs::write(pkg.join("Sources/SharedLeaf/Leaf.swift"), leaf_swift).unwrap();
        std::fs::write(
            root.join("Kit/Kit.swift"),
            "import SharedCore\npublic let kitVal = coreVal\n",
        )
        .unwrap();
        std::fs::write(
            root.join("App/App.swift"),
            "import Kit\nimport SharedCore\npublic let appVal = kitVal + coreVal\n",
        )
        .unwrap();
        std::fs::write(
            root.join("project.yml"),
            r#"name: IntentDiamond
options:
  bundleIdPrefix: io.xcloom.intentdiamond
packages:
  SharedPkg:
    path: Packages/SharedPkg
targets:
  Kit:
    type: framework
    platform: iOS
    deploymentTarget: "16.0"
    sources: [Kit]
    dependencies:
      - package: SharedPkg
        product: SharedCore
  App:
    type: application
    platform: iOS
    deploymentTarget: "16.0"
    sources: [App]
    dependencies:
      - target: Kit
      - package: SharedPkg
        product: SharedCore
"#,
        )
        .unwrap();
    };

    // 1. Positive control: promoted `.automatic` diamond WITHOUT AppIntents stays Eligible.
    let td_ok = tempfile::tempdir().unwrap();
    write_diamond_repo(td_ok.path(), "", "public let leafVal = 1\n");
    let pf_ok = preflight_direct_macos_eligibility(
        td_ok.path(),
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pf_ok,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen
        },
        "promoted diamond without AppIntents must stay Eligible: {pf_ok:?}"
    );

    // 2. Promoted `.automatic` diamond where transitive folded target imports `AppIntents`
    //    must trigger `--engine auto` Fallback BEFORE compiling SPM targets.
    let td_promoted = tempfile::tempdir().unwrap();
    write_diamond_repo(
        td_promoted.path(),
        "",
        "import AppIntents\npublic let leafVal = 1\n",
    );
    let pf_promoted = preflight_direct_macos_eligibility(
        td_promoted.path(),
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            pf_promoted,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("AppIntents") && reason.contains("SharedLeaf")
        ),
        "promoted dynamic SPM target importing AppIntents must fall back in preflight: {pf_promoted:?}"
    );

    // 3. Explicit `.dynamic` SPM product importing `AppIntents` (even without diamond promotion)
    //    must also trigger `--engine auto` Fallback in preflight.
    let td_dyn = tempfile::tempdir().unwrap();
    write_diamond_repo(
        td_dyn.path(),
        "type: .dynamic, ",
        "import AppIntents\npublic let leafVal = 1\n",
    );
    let pf_dyn = preflight_direct_macos_eligibility(
        td_dyn.path(),
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            pf_dyn,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("AppIntents") && reason.contains("SharedLeaf")
        ),
        "explicit .dynamic SPM target importing AppIntents must fall back in preflight: {pf_dyn:?}"
    );
}

#[test]
fn preflight_dynamic_spm_appintents_confines_custom_path_to_package_dir() {
    use crate::direct_macos::{preflight_direct_macos_eligibility, DirectAutoPreflight};
    use crate::pbxproj_build::LinuxProjectKind;

    let write_custom_path_repo = |root: &Path, leaf_path: &str| {
        let pkg = root.join("Packages/SharedPkg");
        std::fs::create_dir_all(pkg.join("Sources/SharedCore")).unwrap();
        std::fs::create_dir_all(root.join("Kit")).unwrap();
        std::fs::create_dir_all(root.join("App")).unwrap();
        std::fs::write(
            pkg.join("Package.swift"),
            format!(
                r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SharedPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "SharedCore", type: .dynamic, targets: ["SharedCore"]),
    ],
    targets: [
        .target(name: "SharedLeaf", path: "{leaf_path}"),
        .target(name: "SharedCore", dependencies: ["SharedLeaf"]),
    ]
)
"#
            ),
        )
        .unwrap();
        std::fs::write(
            pkg.join("Sources/SharedCore/Core.swift"),
            "import SharedLeaf\npublic let coreVal = leafVal\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Kit/Kit.swift"),
            "import SharedCore\npublic let kitVal = coreVal\n",
        )
        .unwrap();
        std::fs::write(
            root.join("App/App.swift"),
            "import Kit\nimport SharedCore\npublic let appVal = kitVal + coreVal\n",
        )
        .unwrap();
        std::fs::write(
            root.join("project.yml"),
            r#"name: CustomPathConfine
options:
  bundleIdPrefix: io.xcloom.custompathconfine
packages:
  SharedPkg:
    path: Packages/SharedPkg
targets:
  Kit:
    type: framework
    platform: iOS
    deploymentTarget: "16.0"
    sources: [Kit]
    dependencies:
      - package: SharedPkg
        product: SharedCore
  App:
    type: application
    platform: iOS
    deploymentTarget: "16.0"
    sources: [App]
    dependencies:
      - target: Kit
      - package: SharedPkg
        product: SharedCore
"#,
        )
        .unwrap();
    };

    // 1. Positive control: valid in-package custom path without AppIntents stays Eligible.
    let td_ok = tempfile::tempdir().unwrap();
    write_custom_path_repo(td_ok.path(), "CustomSources/SharedLeaf");
    std::fs::create_dir_all(
        td_ok
            .path()
            .join("Packages/SharedPkg/CustomSources/SharedLeaf"),
    )
    .unwrap();
    std::fs::write(
        td_ok
            .path()
            .join("Packages/SharedPkg/CustomSources/SharedLeaf/Leaf.swift"),
        "public let leafVal = 1\n",
    )
    .unwrap();
    let pf_ok = preflight_direct_macos_eligibility(
        td_ok.path(),
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pf_ok,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen
        },
        "in-package custom path without AppIntents must stay Eligible: {pf_ok:?}"
    );

    // 2. Traversal `custom_path` (`../../OutsideTarget`) MUST fail closed in preflight even when
    //    the outside directory has no AppIntents imports (proving confinement runs before scan).
    let td_trav = tempfile::tempdir().unwrap();
    let repo_trav = td_trav.path().join("Repo");
    let outside_trav = td_trav.path().join("OutsideTarget");
    std::fs::create_dir_all(&outside_trav).unwrap();
    std::fs::write(outside_trav.join("Leaf.swift"), "public let leafVal = 1\n").unwrap();
    write_custom_path_repo(&repo_trav, "../../../OutsideTarget");
    let pf_trav = preflight_direct_macos_eligibility(
        &repo_trav,
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            pf_trav,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("SwiftPM target path")
                    && (reason.contains("escapes source_root")
                        || reason.contains("outside source_root"))
        ),
        "traversal custom_path must fail closed on confinement in preflight: {pf_trav:?}"
    );

    // 3. Escaping symlink `custom_path` pointing outside `pkg_dir` (even while remaining inside
    //    `repo_root`, so `project.yml` package confinement passes and preflight's per-package
    //    confinement is the guard that fires) MUST fail closed in preflight.
    #[cfg(unix)]
    {
        let td_sym = tempfile::tempdir().unwrap();
        let repo_sym = td_sym.path().join("Repo");
        let outside_pkg_sym = repo_sym.join("OutsidePkgSym");
        std::fs::create_dir_all(&outside_pkg_sym).unwrap();
        std::fs::write(
            outside_pkg_sym.join("Leaf.swift"),
            "public let leafVal = 1\n",
        )
        .unwrap();
        write_custom_path_repo(&repo_sym, "Sources/SymLeaf");
        std::fs::create_dir_all(repo_sym.join("Packages/SharedPkg/Sources")).unwrap();
        std::os::unix::fs::symlink(
            &outside_pkg_sym,
            repo_sym.join("Packages/SharedPkg/Sources/SymLeaf"),
        )
        .unwrap();
        let pf_sym = preflight_direct_macos_eligibility(
            &repo_sym,
            None,
            "App",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        assert!(
            matches!(
                pf_sym,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("SwiftPM target path")
                        && reason.contains("outside source_root")
            ),
            "escaping symlink custom_path must fail closed on confinement in preflight: {pf_sym:?}"
        );
    }
}

#[test]
fn swiftpm_test_preflight_checks_only_active_dynamic_framework_requirements() {
    use crate::direct_macos::{preflight_direct_macos_test_eligibility, DirectAutoPreflight};
    use std::fs;

    use ApplePlatform::{IosSimulator, MacOs};
    for (platform, kind, leaf, reason) in [
        (IosSimulator, "static", "import XCTest", None),
        (
            IosSimulator,
            "dynamic",
            "#if !canImport(Testing)\nimport XCTest\n#endif",
            None,
        ),
        (
            IosSimulator,
            "dynamic",
            "// import XCTest\nlet label = \"import Testing\"",
            None,
        ),
        (
            IosSimulator,
            "dynamic",
            "import TestingUtilities\n#if os(macOS)\nimport XCTest\n#endif",
            None,
        ),
        (
            IosSimulator,
            "dynamic",
            "#if canImport(Testing)\nimport Testing\n#endif",
            Some("Testing"),
        ),
        (
            IosSimulator,
            "dynamic",
            "import class XCTest.XCTestCase",
            Some("XCTest"),
        ),
        (MacOs, "dynamic", "public let value = 1", Some("Versions/A")),
        (MacOs, "static", "import XCTest", None),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let pkg = root.join("Support");
        for dir in ["Tests", "Support/Sources/Helper", "Support/Sources/Leaf"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(
            root.join("Tests/Case.swift"),
            "import XCTest\nimport Helper\n",
        )
        .unwrap();
        fs::write(pkg.join("Sources/Leaf/Leaf.swift"), leaf).unwrap();
        fs::write(pkg.join("Sources/Leaf/Excluded.swift"), "import XCTest").unwrap();
        fs::write(pkg.join("Sources/Helper/Unused.swift"), "import Testing").unwrap();
        fs::write(pkg.join("Sources/Leaf/Fixture.swift"), "import Testing").unwrap();
        fs::write(pkg.join("Sources/Helper/Helper.swift"), "import Leaf\n").unwrap();
        fs::write(
            pkg.join("Package.swift"),
            format!(
                r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "Support",
    products: [
        .library(name: "Helper", type: .{kind}, targets: ["Helper"]),
        .library(name: "Unused", type: .dynamic, targets: ["Leaf"])
    ],
    targets: [
        .target(name: "Leaf", exclude: ["Excluded.swift"], resources: [.copy("Fixture.swift")]),
        .target(name: "Helper", dependencies: ["Leaf"], sources: ["Helper.swift"]),
    ])
"#
            ),
        )
        .unwrap();
        fs::write(
            root.join("project.yml"),
            format!(
                r#"name: Ledger
packages:
  Support:
    path: Support
targets:
  LedgerTests:
    type: bundle.unit-test
    platform: {}
    sources: [Tests]
    dependencies:
      - package: Support
        product: Helper
schemes:
  Ledger:
    build:
      targets:
        LedgerTests: [test]
    test:
      targets: [LedgerTests]
"#,
                if platform == MacOs { "macOS" } else { "iOS" }
            ),
        )
        .unwrap();
        let pf = preflight_direct_macos_test_eligibility(
            root,
            None,
            "Ledger",
            platform,
            &[],
            true,
            None,
        );
        match (reason, &pf) {
            (Some(expected), DirectAutoPreflight::Fallback { reason }) => {
                assert!(
                    reason.contains("Helper")
                        && reason.contains("dynamic")
                        && reason.contains(expected),
                    "{pf:?}"
                );
                assert!(!reason.contains("Unused"), "{pf:?}");
                if platform == IosSimulator {
                    assert!(reason.contains("Leaf"), "{pf:?}");
                }
            }
            (None, DirectAutoPreflight::Eligible { .. }) => {}
            _ => panic!("{platform:?} {kind} {leaf}: {pf:?}"),
        }
    }
}
