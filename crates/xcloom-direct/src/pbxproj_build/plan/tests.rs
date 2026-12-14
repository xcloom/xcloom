use super::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

fn minimal_local_spm_pbxproj(rel_path: &str, as_file_ref: bool) -> String {
    if as_file_ref {
        format!(
            r#"// !$*UTF8*$!
{{
    archiveVersion = 1;
    classes = {{}};
    objectVersion = 56;
    objects = {{
        F001 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
        PKG_REF = {{isa = PBXFileReference; lastKnownFileType = wrapper; path = "{rel_path}"; sourceTree = "<group>"; }};
        B001 = {{isa = PBXBuildFile; fileRef = F001; }};
        PD01 = {{isa = XCSwiftPackageProductDependency; productName = SharedKit; }};
        GRP = {{isa = PBXGroup; children = (F001, PKG_REF,); sourceTree = "<group>"; }};
        SRC = {{isa = PBXSourcesBuildPhase; files = (B001,); }};
        CFG = {{isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = SubApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.subapp; }}; name = Debug; }};
        CL = {{isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; }};
        TGT = {{isa = PBXNativeTarget; buildConfigurationList = CL; buildPhases = (SRC,); name = SubApp; packageProductDependencies = (PD01,); productName = SubApp; productType = "com.apple.product-type.application"; }};
        PROJ = {{isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (TGT,); }};
    }};
    rootObject = PROJ;
}}
"#
        )
    } else {
        format!(
            r#"// !$*UTF8*$!
{{
    archiveVersion = 1;
    classes = {{}};
    objectVersion = 56;
    objects = {{
        F001 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
        B001 = {{isa = PBXBuildFile; fileRef = F001; }};
        LPKG = {{isa = XCLocalSwiftPackageReference; relativePath = "{rel_path}"; }};
        PD01 = {{isa = XCSwiftPackageProductDependency; package = LPKG; productName = SharedKit; }};
        GRP = {{isa = PBXGroup; children = (F001,); sourceTree = "<group>"; }};
        SRC = {{isa = PBXSourcesBuildPhase; files = (B001,); }};
        CFG = {{isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = SubApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.subapp; }}; name = Debug; }};
        CL = {{isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; }};
        TGT = {{isa = PBXNativeTarget; buildConfigurationList = CL; buildPhases = (SRC,); name = SubApp; packageProductDependencies = (PD01,); productName = SubApp; productType = "com.apple.product-type.application"; }};
        PROJ = {{isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; packageReferences = (LPKG,); targets = (TGT,); }};
    }};
    rootObject = PROJ;
}}
"#
        )
    }
}

#[test]
fn parent_relative_local_spm_allowed_within_enclosing_git_root_and_blocked_outside() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("monorepo");
    let sub_dir = repo.join("focus-ios");
    let xp_dir = sub_dir.join("Blockzilla.xcodeproj");
    let shared_pkg = repo.join("MozillaRustComponents");
    let outside_pkg = td.path().join("OutsideSecretPkg");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(&xp_dir).unwrap();
    fs::create_dir_all(&shared_pkg).unwrap();
    fs::create_dir_all(&outside_pkg).unwrap();
    fs::write(sub_dir.join("App.swift"), "struct A {}\n").unwrap();
    fs::write(
            shared_pkg.join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"SharedKit\")\n",
        )
        .unwrap();
    fs::write(
            outside_pkg.join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Outside\")\n",
        )
        .unwrap();

    let pbx_ok = minimal_local_spm_pbxproj("../MozillaRustComponents", false);
    fs::write(xp_dir.join("project.pbxproj"), &pbx_ok).unwrap();
    let proj = PbxProject::parse_xcodeproj(&xp_dir, "Debug")
        .expect("parent-relative local SPM inside git root must succeed");
    assert_eq!(proj.local_spm_packages.len(), 1);
    assert_eq!(
        fs::canonicalize(&proj.local_spm_packages[0]).unwrap(),
        fs::canonicalize(&shared_pkg).unwrap()
    );

    let pbx_ref_ok = minimal_local_spm_pbxproj("../MozillaRustComponents", true);
    fs::write(xp_dir.join("project.pbxproj"), &pbx_ref_ok).unwrap();
    let proj_ref = PbxProject::parse_xcodeproj(&xp_dir, "Debug")
        .expect("parent-relative local SPM PBXFileReference inside git root must succeed");
    assert_eq!(proj_ref.local_spm_packages.len(), 1);
    assert_eq!(
        fs::canonicalize(&proj_ref.local_spm_packages[0]).unwrap(),
        fs::canonicalize(&shared_pkg).unwrap()
    );

    let pbx_escape = minimal_local_spm_pbxproj("../../OutsideSecretPkg", false);
    fs::write(xp_dir.join("project.pbxproj"), &pbx_escape).unwrap();
    let err = PbxProject::parse_xcodeproj(&xp_dir, "Debug")
        .expect_err("escaping past enclosing git root must fail")
        .to_string();
    assert!(
        err.contains("XCLocalSwiftPackageReference"),
        "unexpected error: {err}"
    );

    fs::remove_dir_all(repo.join(".git")).unwrap();
    fs::write(xp_dir.join("project.pbxproj"), &pbx_ok).unwrap();
    assert!(
        PbxProject::parse_xcodeproj(&xp_dir, "Debug").is_err(),
        "parent-relative local SPM outside any git repo must remain rejected"
    );
}

#[test]
fn explicit_confine_root_never_escapes_to_enclosing_git_root_or_across_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let outer_git_repo = td.path().join("outer-repo");
    let untrusted_dir = outer_git_repo.join("untrusted-sub");
    let xp_dir = untrusted_dir.join("Evil.xcodeproj");
    let secret_sibling = outer_git_repo.join("SecretSiblingPkg");
    fs::create_dir_all(outer_git_repo.join(".git")).unwrap();
    fs::create_dir_all(&xp_dir).unwrap();
    fs::create_dir_all(&secret_sibling).unwrap();
    fs::write(untrusted_dir.join("App.swift"), "struct A {}\n").unwrap();
    fs::write(
            secret_sibling.join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Secret\")\n",
        )
        .unwrap();

    let pbx_escape = minimal_local_spm_pbxproj("../SecretSiblingPkg", false);
    fs::write(xp_dir.join("project.pbxproj"), &pbx_escape).unwrap();

    // Explicit `confine_root` = `untrusted_dir` MUST reject `../SecretSiblingPkg` even though
    // an enclosing parent directory (`outer-repo`) has `.git`!
    let err = PbxProject::parse_xcodeproj_for_platform_confined(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        None,
        &BTreeMap::new(),
        &untrusted_dir,
    )
    .expect_err("explicit confine_root must NOT widen to enclosing git root")
    .to_string();
    assert!(
        err.contains("XCLocalSwiftPackageReference"),
        "unexpected error: {err}"
    );

    // Symlinked directory must NOT walk upward into an enclosing git repo!
    #[cfg(unix)]
    {
        let link_sub = outer_git_repo.join("linked-sub");
        std::os::unix::fs::symlink(&untrusted_dir, &link_sub).unwrap();
        assert!(
            find_enclosing_git_root(&link_sub).is_none(),
            "find_enclosing_git_root must not walk across symlinked start directory"
        );
        let sym_git_host = td.path().join("sym-git-host");
        let sym_git_child = sym_git_host.join("child");
        fs::create_dir_all(&sym_git_child).unwrap();
        std::os::unix::fs::symlink(outer_git_repo.join(".git"), sym_git_host.join(".git")).unwrap();
        assert!(
            find_enclosing_git_root(&sym_git_child).is_none(),
            "find_enclosing_git_root must reject symlinked .git marker"
        );
    }
}

#[test]
fn platform_filter_filters_spm_products_and_sdk_usr_include_header_search_paths_are_safe() {
    assert!(is_safe_sdk_usr_include_path(Path::new(
        "/usr/include/libxml2"
    )));
    assert!(!is_safe_sdk_usr_include_path(Path::new("/usr/include")));
    assert!(!is_safe_sdk_usr_include_path(Path::new(
        "/usr/include/../etc"
    )));
    assert!(!is_safe_sdk_usr_include_path(Path::new("/etc/passwd")));

    let td = tempfile::tempdir().unwrap();
    let xp_dir = td.path().join("Multi.xcodeproj");
    fs::create_dir_all(&xp_dir).unwrap();
    fs::write(td.path().join("App.swift"), "struct App {}\n").unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = P_CFG_LIST;
			mainGroup = MAIN_GRP;
			packageReferences = ( R_VIS, R_IOS, R_ALL );
			targets = ( T_APP );
		};
		MAIN_GRP = { isa = PBXGroup; children = ( F_APP ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		R_VIS = { isa = XCRemoteSwiftPackageReference; repositoryURL = "https://example.com/VisionKeyboardKit.git"; };
		R_IOS = { isa = XCRemoteSwiftPackageReference; repositoryURL = "https://example.com/IQKeyboardManager.git"; };
		R_ALL = { isa = XCRemoteSwiftPackageReference; repositoryURL = "https://example.com/SwiftLog.git"; };
		PD_VIS = { isa = XCSwiftPackageProductDependency; package = R_VIS; productName = VisionKeyboardKit; };
		PD_IOS = { isa = XCSwiftPackageProductDependency; package = R_IOS; productName = IQKeyboardManagerSwift; };
		PD_ALL = { isa = XCSwiftPackageProductDependency; package = R_ALL; productName = Logging; };
		BF_VIS = { isa = PBXBuildFile; platformFilters = ( xros, ); productRef = PD_VIS; };
		BF_IOS = { isa = PBXBuildFile; platformFilter = ios; productRef = PD_IOS; };
		BF_ALL = { isa = PBXBuildFile; productRef = PD_ALL; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_VIS, BF_IOS, BF_ALL ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = T_CFG_LIST;
			buildPhases = ( PH_SRC, PH_FW );
			dependencies = ();
			name = MultiApp;
			packageProductDependencies = ( PD_VIS, PD_IOS, PD_ALL );
			productName = MultiApp;
			productType = "com.apple.product-type.application";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.multi; }; name = Debug; };
		P_CFG_LIST = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		T_CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				HEADER_SEARCH_PATHS = ( "$(inherited)", "/usr/include/libxml2" );
				PRODUCT_NAME = MultiApp;
			};
			name = Debug;
		};
		T_CFG_LIST = { isa = XCConfigurationList; buildConfigurations = ( T_CFG ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();

    let ios_proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.1"),
    )
    .unwrap();
    let ios_names: Vec<&str> = ios_proj.targets[0]
        .swift_package_products
        .iter()
        .map(|p| p.product_name.as_str())
        .collect();
    assert!(
        ios_names.contains(&"IQKeyboardManagerSwift"),
        "{ios_names:?}"
    );
    assert!(ios_names.contains(&"Logging"), "{ios_names:?}");
    assert!(
        !ios_names.contains(&"VisionKeyboardKit"),
        "xros-only product must be excluded on ios-simulator: {ios_names:?}"
    );
    assert!(
        ios_proj.targets[0]
            .header_search_dirs
            .contains(&PathBuf::from("/usr/include/libxml2")),
        "safe SDK /usr/include/libxml2 header search path must be preserved"
    );

    let mac_proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::MacOs,
        Some("27.0"),
    )
    .unwrap();
    let mac_names: Vec<&str> = mac_proj.targets[0]
        .swift_package_products
        .iter()
        .map(|p| p.product_name.as_str())
        .collect();
    assert_eq!(
        mac_names,
        vec!["Logging"],
        "both xros and singular ios-filtered products must be excluded on macOS"
    );
}

#[test]
fn resolve_host_app_disambiguates_multiplatform_shared_product_name() {
    let td = tempfile::tempdir().unwrap();
    let xp_dir = td.path().join("Reader.xcodeproj");
    fs::create_dir_all(&xp_dir).unwrap();
    fs::write(td.path().join("App.swift"), "struct App {}\n").unwrap();
    fs::write(td.path().join("Tests.swift"), "struct Tests {}\n").unwrap();

    // Matches NetNewsWire.xcodeproj: macOS app target (`Reader`) is declared BEFORE iOS app target
    // (`Reader-iOS`), BOTH set `PRODUCT_NAME = Reader`, and only macOS `Reader` links `Sparkle`.
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = {
			isa = PBXProject;
			attributes = {
				TargetAttributes = {
					T_IOS_TESTS = { TestTargetID = T_IOS; };
					T_MAC_TESTS = { TestTargetID = T_MAC; };
				};
			};
			buildConfigurationList = P_CL;
			mainGroup = GRP;
			packageReferences = ( R_SPARKLE );
			targets = ( T_MAC, T_MAC_TESTS, T_IOS, T_IOS_TESTS );
		};
		GRP = { isa = PBXGroup; children = ( F_APP, F_TST ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		F_TST = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests.swift; sourceTree = "<group>"; };
		BF_MAC = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_IOS = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_MAC_T = { isa = PBXBuildFile; fileRef = F_TST; };
		BF_IOS_T = { isa = PBXBuildFile; fileRef = F_TST; };
		R_SPARKLE = { isa = XCRemoteSwiftPackageReference; repositoryURL = "https://github.com/sparkle-project/Sparkle"; };
		PD_SPARKLE = { isa = XCSwiftPackageProductDependency; package = R_SPARKLE; productName = Sparkle; };
		BF_SPARKLE = { isa = PBXBuildFile; productRef = PD_SPARKLE; };
		PH_SRC_MAC = { isa = PBXSourcesBuildPhase; files = ( BF_MAC ); };
		PH_FW_MAC = { isa = PBXFrameworksBuildPhase; files = ( BF_SPARKLE ); };
		PH_SRC_IOS = { isa = PBXSourcesBuildPhase; files = ( BF_IOS ); };
		PH_SRC_MAC_T = { isa = PBXSourcesBuildPhase; files = ( BF_MAC_T ); };
		PH_SRC_IOS_T = { isa = PBXSourcesBuildPhase; files = ( BF_IOS_T ); };
		DEP_IOS = { isa = PBXTargetDependency; target = T_IOS; };
		DEP_MAC = { isa = PBXTargetDependency; target = T_MAC; };
		T_MAC = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_MAC;
			buildPhases = ( PH_SRC_MAC, PH_FW_MAC );
			dependencies = ();
			name = Reader;
			packageProductDependencies = ( PD_SPARKLE );
			productName = Reader;
			productType = "com.apple.product-type.application";
		};
		T_MAC_TESTS = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_MAC_T;
			buildPhases = ( PH_SRC_MAC_T );
			dependencies = ( DEP_MAC );
			name = ReaderTests;
			productName = ReaderTests;
			productType = "com.apple.product-type.bundle.unit-test";
		};
		T_IOS = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_IOS;
			buildPhases = ( PH_SRC_IOS );
			dependencies = ();
			name = "Reader-iOS";
			productName = Reader;
			productType = "com.apple.product-type.application";
		};
		T_IOS_TESTS = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_IOS_T;
			buildPhases = ( PH_SRC_IOS_T );
			dependencies = ( DEP_IOS );
			name = "Reader-iOSTests";
			productName = "Reader-iOSTests";
			productType = "com.apple.product-type.bundle.unit-test";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.reader; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_MAC = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Reader; SDKROOT = macosx; }; name = Debug; };
		CL_MAC = { isa = XCConfigurationList; buildConfigurations = ( CFG_MAC ); defaultConfigurationName = Debug; };
		CFG_MAC_T = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = ReaderTests;
				SDKROOT = macosx;
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Reader.app/Contents/MacOS/Reader";
			};
			name = Debug;
		};
		CL_MAC_T = { isa = XCConfigurationList; buildConfigurations = ( CFG_MAC_T ); defaultConfigurationName = Debug; };
		CFG_IOS = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = Reader;
				SDKROOT = iphoneos;
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
			};
			name = Debug;
		};
		CL_IOS = { isa = XCConfigurationList; buildConfigurations = ( CFG_IOS ); defaultConfigurationName = Debug; };
		CFG_IOS_T = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = "Reader-iOSTests";
				SDKROOT = iphoneos;
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Reader.app/Reader";
			};
			name = Debug;
		};
		CL_IOS_T = { isa = XCConfigurationList; buildConfigurations = ( CFG_IOS_T ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();

    let mut proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .unwrap();

    let ios_tests = proj
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    let mac_tests = proj
        .targets
        .iter()
        .find(|t| t.name == "ReaderTests")
        .unwrap();

    // Tier 1: TestTargetID selects `Reader-iOS` for iOS tests and `Reader` for macOS tests.
    let ios_host = proj.resolve_host_app_target_for_test(ios_tests).unwrap();
    assert_eq!(ios_host.name, "Reader-iOS");
    assert!(
        ios_host.swift_package_products.is_empty(),
        "iOS host app must not pull in macOS-only Sparkle"
    );
    assert_eq!(
        proj.resolve_host_app_target_for_test(mac_tests)
            .unwrap()
            .name,
        "Reader"
    );

    // Tier 2: without TestTargetID, explicit PBXTargetDependency still selects `Reader-iOS`.
    proj.test_target_ids.clear();
    let ios_tests = proj
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    assert_eq!(
        proj.resolve_host_app_target_for_test(ios_tests)
            .unwrap()
            .name,
        "Reader-iOS"
    );

    // Tier 3: without TestTargetID or PBXTargetDependency, SUPPORTED_PLATFORMS/SDKROOT still selects `Reader-iOS`.
    proj.targets
        .iter_mut()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap()
        .dependency_target_ids
        .clear();
    let ios_tests = proj
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    assert_eq!(
        proj.resolve_host_app_target_for_test(ios_tests)
            .unwrap()
            .name,
        "Reader-iOS"
    );

    // Tier 4: even without test target SDKROOT/SUPPORTED_PLATFORMS, flat `.app/Reader` layout picks `Reader-iOS`.
    let t_mut = proj
        .targets
        .iter_mut()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    t_mut.build_settings.remove("SUPPORTED_PLATFORMS");
    t_mut.build_settings.remove("SDKROOT");
    let ios_tests = proj
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    assert_eq!(
        proj.resolve_host_app_target_for_test(ios_tests)
            .unwrap()
            .name,
        "Reader-iOS"
    );

    // Tier 4 edge cases:
    // 4a. Unexpanded `.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/Reader` must NOT trigger flat-app
    //     disambiguation (falls back to declaration-order first match `Reader`).
    let mut proj_unexpanded = proj.clone();
    proj_unexpanded
        .targets
        .iter_mut()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap()
        .build_settings
        .insert(
            "TEST_HOST".into(),
            "$(BUILT_PRODUCTS_DIR)/Reader.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/Reader".into(),
        );
    let unexp_tests = proj_unexpanded
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    assert_eq!(
        proj_unexpanded
            .resolve_host_app_target_for_test(unexp_tests)
            .unwrap()
            .name,
        "Reader",
        "unexpanded .app/$(...) must not be treated as a flat iOS .app/<exec> path"
    );

    // 4b. Flat `.app/Reader` falls back to a universal target (`macosx iphoneos iphonesimulator`)
    //     over a macOS-only target when no iOS-only candidate exists, and prefers iOS-only over
    //     universal when both exist.
    let mut proj_universal = proj.clone();
    let ios_app = proj_universal
        .targets
        .iter_mut()
        .find(|t| t.name == "Reader-iOS")
        .unwrap();
    ios_app.build_settings.insert(
        "SUPPORTED_PLATFORMS".into(),
        "macosx iphoneos iphonesimulator".into(),
    );
    ios_app.build_settings.remove("SDKROOT");
    let univ_tests = proj_universal
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    assert_eq!(
        proj_universal
            .resolve_host_app_target_for_test(univ_tests)
            .unwrap()
            .name,
        "Reader-iOS",
        "flat .app/Reader must fall back to universal target over macOS-only target"
    );

    // 4c. Unknown `SUPPORTED_PLATFORMS = driverkit` yields empty declared families (never falsely
    //     matching flat iOS layout ahead of `Reader-iOS`).
    let mut proj_unknown = proj.clone();
    let mac_app = proj_unknown
        .targets
        .iter_mut()
        .find(|t| t.name == "Reader")
        .unwrap();
    mac_app
        .build_settings
        .insert("SUPPORTED_PLATFORMS".into(), "driverkit".into());
    mac_app.build_settings.remove("SDKROOT");
    let unk_tests = proj_unknown
        .targets
        .iter()
        .find(|t| t.name == "Reader-iOSTests")
        .unwrap();
    assert_eq!(
        proj_unknown
            .resolve_host_app_target_for_test(unk_tests)
            .unwrap()
            .name,
        "Reader-iOS",
        "unknown SUPPORTED_PLATFORMS token must not falsely match flat iOS bundle layout"
    );
}

#[test]
fn platform_filter_skips_macos_only_xcframework_on_ios_and_keeps_on_macos() {
    let td = tempfile::tempdir().unwrap();
    let xp_dir = td.path().join("MultiXcf.xcodeproj");
    fs::create_dir_all(&xp_dir).unwrap();
    fs::create_dir_all(td.path().join("Vendor/Sparkle.xcframework")).unwrap();
    fs::write(td.path().join("App.swift"), "struct App {}\n").unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = P_CL;
			mainGroup = GRP;
			targets = ( T_APP );
		};
		GRP = { isa = PBXGroup; children = ( F_APP, F_SPARKLE ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		F_SPARKLE = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/Sparkle.xcframework; sourceTree = "<group>"; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SPARKLE = { isa = PBXBuildFile; fileRef = F_SPARKLE; platformFilters = ( macos, ); };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_SPARKLE ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = P_CL;
			buildPhases = ( PH_SRC, PH_FW );
			dependencies = ();
			name = MultiXcf;
			productName = MultiXcf;
			productType = "com.apple.product-type.application";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = MultiXcf; PRODUCT_BUNDLE_IDENTIFIER = com.example.multixcf; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();

    let ios_proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .unwrap();
    assert!(
        ios_proj.targets[0].xcframeworks.is_empty(),
        "macos-filtered Sparkle.xcframework must be excluded on ios-simulator: {:?}",
        ios_proj.targets[0].xcframeworks
    );

    let mac_proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::MacOs,
        Some("27.2"),
    )
    .unwrap();
    assert_eq!(
        mac_proj.targets[0].xcframeworks.len(),
        1,
        "macos-filtered Sparkle.xcframework must be preserved on macOS"
    );
    assert!(mac_proj.targets[0].xcframeworks[0].ends_with("Sparkle.xcframework"));
}

#[test]
fn pbx_sources_build_phase_resolves_localized_intentdefinition_variant_group_and_class_prefix() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Base.lproj")).unwrap();
    fs::create_dir_all(root.join("fr.lproj")).unwrap();
    fs::create_dir_all(root.join("en.lproj")).unwrap();
    fs::write(root.join("main.swift"), "import Intents\n").unwrap();
    fs::write(root.join("Base.lproj/Intents.intentdefinition"), "<plist/>").unwrap();
    fs::write(root.join("fr.lproj/Intents.strings"), "\"k\" = \"v\";\n").unwrap();
    fs::write(root.join("en.lproj/Intents.strings"), "\"k\" = \"v\";\n").unwrap();
    let xp_dir = root.join("Demo.xcodeproj");
    fs::create_dir_all(&xp_dir).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		ROOT = {
			isa = PBXProject;
			attributes = { CLASSPREFIX = MyPrefix; };
			buildConfigurationList = P_CL;
			mainGroup = G_MAIN;
			targets = ( T_APP );
		};
		G_MAIN = { isa = PBXGroup; children = ( F_MAIN, V_INTENTS ); sourceTree = "<group>"; };
		F_MAIN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = main.swift; sourceTree = "<group>"; };
		F_BASE = { isa = PBXFileReference; lastKnownFileType = file.intentdefinition; name = Base; path = Base.lproj/Intents.intentdefinition; sourceTree = "<group>"; };
		F_EN = { isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = en; path = en.lproj/Intents.strings; sourceTree = "<group>"; };
		F_FR = { isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = fr; path = fr.lproj/Intents.strings; sourceTree = "<group>"; };
		V_INTENTS = { isa = PBXVariantGroup; children = ( F_EN, F_BASE, F_FR ); name = Intents.intentdefinition; sourceTree = "<group>"; };
		BF_MAIN = { isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_INTENTS = { isa = PBXBuildFile; fileRef = V_INTENTS; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_MAIN, BF_INTENTS ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = P_CL;
			buildPhases = ( PH_SRC );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .unwrap();
    let app = &proj.targets[0];
    assert_eq!(
        app.intent_definitions,
        vec![root.join("Base.lproj/Intents.intentdefinition")],
        "PBXVariantGroup in PBXSourcesBuildPhase must resolve Base.lproj/Intents.intentdefinition once"
    );
    assert_eq!(
        app.build_settings
            .get("PROJECT_CLASS_PREFIX")
            .map(String::as_str),
        Some("MyPrefix"),
        "PBXProject.attributes.CLASSPREFIX must populate PROJECT_CLASS_PREFIX"
    );
    assert!(
        app.resources.contains(&PbxResourceItem::LocalizedFile {
            lang: "fr".to_string(),
            path: root.join("fr.lproj/Intents.strings"),
        }),
        "localized .strings siblings must be preserved as localized resources: {:?}",
        app.resources
    );
    assert!(
        app.resources.contains(&PbxResourceItem::LocalizedFile {
            lang: "en".to_string(),
            path: root.join("en.lproj/Intents.strings"),
        }),
        "en.lproj/Intents.strings sibling must be preserved: {:?}",
        app.resources
    );
    let with_attr = |attrs: &str| {
        let edited = pbx.replace(
            "fileRef = V_INTENTS;",
            &format!("fileRef = V_INTENTS; settings = {{ ATTRIBUTES = ({attrs},); }};"),
        );
        fs::write(xp_dir.join("project.pbxproj"), edited).unwrap();
        PbxProject::parse_xcodeproj_for_platform(
            &xp_dir,
            "Debug",
            ApplePlatform::IosSimulator,
            Some("27.2"),
        )
        .unwrap()
    };
    let project = with_attr("project_codegen");
    assert_eq!(
        project.targets[0].build_settings["INTENTS_CODEGEN_VISIBILITY"],
        "project"
    );
    let disabled = with_attr("no_codegen");
    assert_eq!(
        disabled.targets[0].build_settings["INTENTS_CODEGEN_LANGUAGE"],
        "None"
    );
    assert_eq!(
        disabled.targets[0].intent_definitions,
        app.intent_definitions
    );
    let conflicting = with_attr("no_codegen, project_codegen");
    assert!(conflicting
        .unsupported_inputs
        .iter()
        .any(|i| i.category == "intents"));
}

#[test]
fn synchronized_root_group_prunes_nested_local_swiftpm_package_dirs() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("App/Packages/Actions/Sources/Actions")).unwrap();
    fs::create_dir_all(root.join("App/Packages/ComponentViews/Sources/ComponentViews")).unwrap();
    fs::create_dir_all(root.join("App/RegularSubdir")).unwrap();
    fs::write(root.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(root.join("App/RegularSubdir/Helper.swift"), "let h = 1\n").unwrap();
    for pkg in ["Actions", "ComponentViews"] {
        fs::write(
            root.join(format!("App/Packages/{pkg}/Package.swift")),
            format!("// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"{pkg}\")\n"),
        )
        .unwrap();
        fs::write(
            root.join(format!("App/Packages/{pkg}/Sources/{pkg}/{pkg}.swift")),
            "public struct S {}\n",
        )
        .unwrap();
    }
    let xp_dir = root.join("Demo.xcodeproj");
    fs::create_dir_all(&xp_dir).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 77;
	objects = {
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = P_CL;
			mainGroup = G_MAIN;
			targets = ( T_APP );
		};
		G_MAIN = { isa = PBXGroup; children = ( SG_APP ); sourceTree = "<group>"; };
		SG_APP = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = (); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = P_CL;
			buildPhases = ( PH_SRC );
			dependencies = ();
			fileSystemSynchronizedGroups = ( SG_APP );
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .unwrap();
    let app = &proj.targets[0];
    let src_paths: Vec<PathBuf> = app.sources.iter().map(|s| s.path.clone()).collect();
    assert!(src_paths.contains(&root.join("App/App.swift")));
    assert!(src_paths.contains(&root.join("App/RegularSubdir/Helper.swift")));
    assert!(
        !src_paths
            .iter()
            .any(|p| p.to_string_lossy().contains("Package.swift")
                || p.to_string_lossy().contains("Packages/Actions")
                || p.to_string_lossy().contains("Packages/ComponentViews")),
        "nested local SwiftPM package directories must be pruned from synchronized group sources: {src_paths:?}"
    );
    assert!(
        proj.local_spm_packages
            .contains(&root.join("App/Packages/Actions"))
            && proj
                .local_spm_packages
                .contains(&root.join("App/Packages/ComponentViews")),
        "nested local SwiftPM packages must still be discovered in local_spm_packages: {:?}",
        proj.local_spm_packages
    );
    assert!(
        app.resources
            .contains(&PbxResourceItem::BundleFile(root.join("App/Packages/Actions")))
            && app.resources.contains(&PbxResourceItem::BundleFile(
                root.join("App/Packages/ComponentViews")
            )),
        "Xcode 27.2 copies nested Package.swift dirs inside a synchronized root group as opaque folder resources (CpResource): {:?}",
        app.resources
    );
}

#[test]
fn sync_group_prunes_docc_and_frameworks_phase_parses_weak_attribute() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("App/Documentation.docc")).unwrap();
    fs::write(root.join("App/App.swift"), "struct App {}\n").unwrap();
    fs::write(root.join("App/Documentation.docc/Guide.md"), "# Guide\n").unwrap();
    let xp_dir = root.join("Demo.xcodeproj");
    fs::create_dir_all(&xp_dir).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = G_MAIN; targets = ( T_APP ); };
		G_MAIN = { isa = PBXGroup; children = ( SG_APP, F_VK, F_UI ); sourceTree = "<group>"; };
		SG_APP = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
		F_VK = { isa = PBXFileReference; lastKnownFileType = wrapper.framework; name = VisionKit.framework; path = System/Library/Frameworks/VisionKit.framework; sourceTree = SDKROOT; };
		F_UI = { isa = PBXFileReference; lastKnownFileType = wrapper.framework; name = UIKit.framework; path = System/Library/Frameworks/UIKit.framework; sourceTree = SDKROOT; };
		BF_VK = { isa = PBXBuildFile; fileRef = F_VK; settings = { ATTRIBUTES = ( Weak, ); }; };
		BF_UI = { isa = PBXBuildFile; fileRef = F_UI; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = (); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_VK, BF_UI ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = P_CL;
			buildPhases = ( PH_SRC, PH_FW );
			dependencies = ();
			fileSystemSynchronizedGroups = ( SG_APP );
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; TARGETED_DEVICE_FAMILY = "1,2,6,7"; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp_dir.join("project.pbxproj"), pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj_for_platform(
        &xp_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .unwrap();
    let app = &proj.targets[0];
    assert_eq!(app.system_frameworks, vec!["UIKit".to_string()]);
    assert_eq!(app.weak_system_frameworks, vec!["VisionKit".to_string()]);
    assert!(
        !app.resources
            .iter()
            .any(|r| format!("{r:?}").contains("Guide.md")),
        ".docc documentation catalog must be pruned from synchronized group resources: {:?}",
        app.resources
    );
}

#[test]
fn derived_source_packages_header_search_paths_remap_confined_and_reject_escapes() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let sp_dir = td.path().join("dd/SourcePackages");
    let realm_inc = sp_dir.join("checkouts/realm-swift/include");
    let grdb_inc = sp_dir.join("checkouts/GRDB.swift/Sources/GRDBSQLite");
    fs::create_dir_all(&src_root).unwrap();
    fs::create_dir_all(&realm_inc).unwrap();
    fs::create_dir_all(&grdb_inc).unwrap();

    let mut out = Vec::new();
    push_header_search_path_token(
        "$(BUILD_DIR)/../../SourcePackages/checkouts/realm-swift/include",
        &src_root,
        &src_root,
        &mut out,
        None,
    )
    .expect("two-hop DerivedData SourcePackages checkout header path must be accepted");
    push_header_search_path_token(
        "$(BUILD_DIR)/../../../../../SourcePackages/checkouts/GRDB.swift/Sources/GRDBSQLite",
        &src_root,
        &src_root,
        &mut out,
        None,
    )
    .expect("multi-hop DerivedData SourcePackages checkout header path must be accepted");
    assert_eq!(
        out,
        vec![
            PathBuf::from("/__xcloom_source_packages__/checkouts/realm-swift/include"),
            PathBuf::from("/__xcloom_source_packages__/checkouts/GRDB.swift/Sources/GRDBSQLite"),
        ]
    );
    assert!(is_safe_derived_source_packages_path(&out[0]));
    assert!(is_safe_derived_source_packages_path(&out[1]));

    let sdk = Path::new("/SDK");
    assert_eq!(
        remap_header_search_dir(&out[0], sdk, &src_root, std::slice::from_ref(&sp_dir)),
        Some(realm_inc.clone())
    );
    assert_eq!(
        remap_header_search_dir(&out[1], sdk, &src_root, std::slice::from_ref(&sp_dir)),
        Some(grdb_inc.clone())
    );
    // Missing checkout omits the virtual sentinel instead of passing a bogus path to clang/swiftc.
    assert_eq!(
        remap_header_search_dir(
            Path::new("/__xcloom_source_packages__/checkouts/missing/include"),
            sdk,
            &src_root,
            std::slice::from_ref(&sp_dir),
        ),
        None
    );

    // Escaping paths MUST still fail closed at parse/confinement time.
    for bad in [
        "$(BUILD_DIR)/../../SourcePackages/../../etc",
        "$(BUILD_DIR)/../../../etc",
        "$(BUILD_DIR)/../../SourcePackages/checkouts/../outside",
        "$(BUILD_DIR)/../../SourcePackages/other/foo",
    ] {
        assert!(
            parse_derived_source_packages_header_token(bad).is_none(),
            "escape candidate '{bad}' must not parse as safe SourcePackages token"
        );
        let err = push_header_search_path_token(bad, &src_root, &src_root, &mut out, None)
            .expect_err(&format!("escape candidate '{bad}' must fail confinement"));
        assert!(
            err.to_string().contains("escapes source_root"),
            "unexpected error for '{bad}': {err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn remap_header_search_dir_rejects_symlinked_repo_local_source_packages_escape() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    let outside_inc = outside.join("checkouts/evil/include");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside_inc).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join("SourcePackages")).unwrap();

    let res = remap_header_search_dir(
        Path::new("/__xcloom_source_packages__/checkouts/evil/include"),
        Path::new("/SDK"),
        &repo,
        &[],
    );
    assert_eq!(
        res, None,
        "symlinked source_root/SourcePackages pointing outside repo must not be followed"
    );
}

#[test]
fn partition_header_search_dirs_uses_target_srcroot_for_workspace_subprojects() {
    let td = tempfile::tempdir().unwrap();
    let ws_root = td.path().join("workspace");
    let sub_root = ws_root.join("SubProj");
    let sub_explicit = sub_root.join("PublicInc");
    let sub_implicit = sub_root.join("PrivateVendored");
    fs::create_dir_all(&sub_explicit).unwrap();
    fs::create_dir_all(&sub_implicit).unwrap();

    let mut build_settings = BTreeMap::new();
    build_settings.insert("ALWAYS_SEARCH_USER_PATHS".into(), "NO".into());
    build_settings.insert("SRCROOT".into(), sub_root.display().to_string());
    build_settings.insert("HEADER_SEARCH_PATHS".into(), "PublicInc".into());

    let target = ResolvedPbxTarget {
        id: "SUB".into(),
        name: "Sub".into(),
        product_name: "Sub".into(),
        module_name: "Sub".into(),
        bundle_id: "io.xcloom.sub".into(),
        product_type: "com.apple.product-type.framework".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: Default::default(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        header_search_dirs: vec![sub_explicit.clone(), sub_implicit.clone()],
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
    };

    let effective = vec![sub_explicit.clone(), sub_implicit.clone()];
    let (angle, quote) = partition_header_search_dirs(&target, &ws_root, &effective);
    assert_eq!(
        angle,
        vec![sub_explicit],
        "workspace subproject relative HEADER_SEARCH_PATHS must resolve against SRCROOT and stay -I"
    );
    assert_eq!(
        quote,
        vec![sub_implicit],
        "workspace subproject implicit project_header_dirs must move to -iquote"
    );
}

#[test]
fn copy_files_embed_frameworks_records_embedded_spm_products_with_platform_filter() {
    let td = tempfile::tempdir().unwrap();
    let proj_dir = td.path().join("EmbedSpm.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		PRJ = { isa = PBXProject; buildConfigurationList = CL_P; mainGroup = G_MAIN; targets = ( T_EXT ); };
		G_MAIN = { isa = PBXGroup; children = (); sourceTree = "<group>"; };
		CL_P = { isa = XCConfigurationList; buildConfigurations = ( C_P ); defaultConfigurationName = Debug; };
		C_P = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
		CL_T = { isa = XCConfigurationList; buildConfigurations = ( C_T ); defaultConfigurationName = Debug; };
		C_T = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Widgets; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.widgets; }; };
		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_T;
			buildPhases = ( PH_EMBED, PH_RES );
			dependencies = ();
			name = Widgets;
			packageProductDependencies = ( PD_DYN, PD_MAC );
			productName = Widgets;
			productType = "com.apple.product-type.app-extension";
		};
		PD_DYN = { isa = XCSwiftPackageProductDependency; productName = BackyardBirdsData; };
		PD_MAC = { isa = XCSwiftPackageProductDependency; productName = MacOnlyKit; };
		BF_DYN = { isa = PBXBuildFile; productRef = PD_DYN; };
		BF_MAC = { isa = PBXBuildFile; platformFilters = ( macos, ); productRef = PD_MAC; };
		PH_EMBED = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_DYN, BF_MAC ); name = "Embed Frameworks"; };
		PH_RES = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 7; files = ( BF_DYN ); name = "Copy Resources"; };
	};
	rootObject = PRJ;
}
"#;
    let pbx_path = proj_dir.join("project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();
    let parsed = PbxProject::parse_xcodeproj_for_platform(
        &proj_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .expect("parse_xcodeproj_for_platform must succeed");
    let ext = parsed.targets.iter().find(|t| t.name == "Widgets").unwrap();
    assert_eq!(
        ext.embedded_spm_products,
        vec!["BackyardBirdsData".to_string()],
        "must record only platform-matching SPM products in Frameworks (dstSubfolderSpec = 10)"
    );
}

#[test]
fn copy_files_embed_frameworks_records_embedded_xcframeworks_and_excludes_link_only() {
    let td = tempfile::tempdir().unwrap();
    let proj_dir = td.path().join("EmbedXcf.xcodeproj");
    let link_only_xcf = td.path().join("Vendor/LinkOnly.xcframework");
    let embedded_xcf = td.path().join("Vendor/EmbeddedKit.xcframework");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::create_dir_all(&link_only_xcf).unwrap();
    fs::create_dir_all(&embedded_xcf).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		PRJ = { isa = PBXProject; buildConfigurationList = CL_P; mainGroup = G_MAIN; targets = ( T_APP ); };
		G_MAIN = { isa = PBXGroup; children = ( F_LINK, F_EMB ); sourceTree = "<group>"; };
		F_LINK = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/LinkOnly.xcframework; sourceTree = "<group>"; };
		F_EMB = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/EmbeddedKit.xcframework; sourceTree = "<group>"; };
		CL_P = { isa = XCConfigurationList; buildConfigurations = ( C_P ); defaultConfigurationName = Debug; };
		C_P = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
		CL_T = { isa = XCConfigurationList; buildConfigurations = ( C_T ); defaultConfigurationName = Debug; };
		C_T = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = DemoApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.demo; }; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_T;
			buildPhases = ( PH_FW, PH_EMBED );
			dependencies = ();
			name = DemoApp;
			productName = DemoApp;
			productType = "com.apple.product-type.application";
		};
		BF_LINK = { isa = PBXBuildFile; fileRef = F_LINK; };
		BF_EMB_LINK = { isa = PBXBuildFile; fileRef = F_EMB; };
		BF_EMB_COPY = { isa = PBXBuildFile; fileRef = F_EMB; };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK, BF_EMB_LINK ); };
		PH_EMBED = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_COPY ); name = "Embed Frameworks"; };
	};
	rootObject = PRJ;
}
"#;
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
    let parsed = PbxProject::parse_xcodeproj_for_platform(
        &proj_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .expect("parse_xcodeproj_for_platform must succeed");
    let app = parsed.targets.iter().find(|t| t.name == "DemoApp").unwrap();
    assert_eq!(app.xcframeworks.len(), 2, "both xcframeworks are linked");
    assert_eq!(
        app.embedded_xcframeworks,
        vec![embedded_xcf],
        "only Embed Frameworks (dstSubfolderSpec=10) xcframework must appear in embedded_xcframeworks, never link-only LinkOnly.xcframework"
    );
}

#[test]
fn confined_spm_manifest_parser_preserves_dynamic_static_and_fails_closed_on_dynamic_expr() {
    use crate::spm_graph::SpmProductKind;

    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("ConfinedDyn");
    fs::create_dir_all(pkg.join("Sources/Foo")).unwrap();
    fs::write(pkg.join("Sources/Foo/Foo.swift"), "public struct Foo {}\n").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ConfinedDyn",
    products: [
        .library(name: "FooDyn", type: .dynamic, targets: ["Foo"]),
        .library(name: "FooStat", type: .static, targets: ["Foo"]),
        .library(name: "FooAuto", targets: ["Foo"]),
    ],
    targets: [
        .target(name: "Foo"),
    ]
)
"#,
    )
    .unwrap();

    let parsed =
        crate::pbxproj_build::parse_spm_package_manifest_confined(&pkg, td.path(), None, None)
            .expect("confined parser must parse .dynamic, .static, and automatic library products");
    let kinds: BTreeMap<&str, SpmProductKind> = parsed
        .products
        .iter()
        .map(|p| (p.name.as_str(), p.kind))
        .collect();
    assert_eq!(kinds.get("FooDyn"), Some(&SpmProductKind::Dynamic));
    assert_eq!(kinds.get("FooStat"), Some(&SpmProductKind::Static));
    assert_eq!(kinds.get("FooAuto"), Some(&SpmProductKind::Automatic));

    // Backward-compat Package@swift-5.7.swift (tools 5.7, automatic) beside Package.swift
    // (tools 5.9, type: .dynamic): confined mode must use canonical SwiftPM selection and pick
    // Package.swift -> SpmProductKind::Dynamic (NOT lexicographic Package@swift-5.7.swift).
    let compat_pkg = td.path().join("ConfinedCompat");
    fs::create_dir_all(compat_pkg.join("Sources/Kit")).unwrap();
    fs::write(
        compat_pkg.join("Sources/Kit/Kit.swift"),
        "public struct Kit {}\n",
    )
    .unwrap();
    fs::write(
        compat_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ConfinedCompat",
    products: [
        .library(name: "Kit", type: .dynamic, targets: ["Kit"]),
    ],
    targets: [.target(name: "Kit")]
)
"#,
    )
    .unwrap();
    fs::write(
        compat_pkg.join("Package@swift-5.7.swift"),
        r#"// swift-tools-version: 5.7
import PackageDescription
let package = Package(
    name: "ConfinedCompat",
    products: [
        .library(name: "Kit", targets: ["Kit"]),
    ],
    targets: [.target(name: "Kit")]
)
"#,
    )
    .unwrap();
    for sv in [Some("Apple Swift version 6.4.2"), None] {
        let compat = crate::pbxproj_build::parse_spm_package_manifest_confined(
            &compat_pkg,
            td.path(),
            None,
            sv,
        )
        .expect("confined manifest with backward-compat 5.7 must parse");
        assert_eq!(
            compat
                .products
                .iter()
                .find(|p| p.name == "Kit")
                .map(|p| p.kind),
            Some(SpmProductKind::Dynamic),
            "swift_version={sv:?} must select Package.swift (tools 5.9, .dynamic) over Package@swift-5.7.swift"
        );
    }

    // Numeric ordering (`5.10` > `5.9`, never lexicographic `"5.10" < "5.9"`) and swift_version cap.
    let num_pkg = td.path().join("ConfinedNumeric");
    fs::create_dir_all(num_pkg.join("Sources/Kit")).unwrap();
    fs::write(
        num_pkg.join("Sources/Kit/Kit.swift"),
        "public struct Kit {}\n",
    )
    .unwrap();
    fs::write(
        num_pkg.join("Package.swift"),
        "// swift-tools-version: 5.5\nimport PackageDescription\nlet package = Package(name: \"N\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        num_pkg.join("Package@swift-5.9.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"N\", products: [.library(name: \"Kit\", targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    fs::write(
        num_pkg.join("Package@swift-5.10.swift"),
        "// swift-tools-version: 5.10\nimport PackageDescription\nlet package = Package(name: \"N\", products: [.library(name: \"Kit\", type: .dynamic, targets: [\"Kit\"])], targets: [.target(name: \"Kit\")])\n",
    )
    .unwrap();
    let p_64 = crate::pbxproj_build::parse_spm_package_manifest_confined(
        &num_pkg,
        td.path(),
        None,
        Some("Apple Swift version 6.4.2"),
    )
    .unwrap();
    assert_eq!(p_64.products[0].kind, SpmProductKind::Dynamic);
    let p_59 = crate::pbxproj_build::parse_spm_package_manifest_confined(
        &num_pkg,
        td.path(),
        None,
        Some("Apple Swift version 5.9.2"),
    )
    .unwrap();
    assert_eq!(p_59.products[0].kind, SpmProductKind::Automatic);

    // Negative fixture: unparseable linkage expression in `.library(type: ...)` fails closed with
    // DirectUnsupportedError instead of silently downgrading to Automatic.
    let bad_pkg = td.path().join("ConfinedDynExpr");
    fs::create_dir_all(bad_pkg.join("Sources/Bar")).unwrap();
    fs::write(
        bad_pkg.join("Sources/Bar/Bar.swift"),
        "public struct Bar {}\n",
    )
    .unwrap();
    fs::write(
        bad_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let linkType: Product.Library.LibraryType = .dynamic
let package = Package(
    name: "ConfinedDynExpr",
    products: [
        .library(name: "Bar", type: linkType, targets: ["Bar"]),
    ],
    targets: [.target(name: "Bar")]
)
"#,
    )
    .unwrap();
    let err =
        crate::pbxproj_build::parse_spm_package_manifest_confined(&bad_pkg, td.path(), None, None)
            .expect_err("unparsed `type: linkType` expression must fail closed in confined mode");
    assert!(
        crate::unsupported::DirectUnsupportedError::find(&err).is_some(),
        "expected typed DirectUnsupportedError, got: {err:#}"
    );
}

#[test]
fn sync_group_build_phase_membership_exception_set_includes_explicit_resources_and_sources() {
    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("App/Resources");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(td.path().join("App/Main.swift"), "struct Main {}\n").unwrap();
    fs::write(src_dir.join("payload.deb"), b"deb").unwrap();
    fs::write(src_dir.join("excluded_only.txt"), b"skip").unwrap();
    fs::write(src_dir.join("normal.txt"), b"keep").unwrap();
    let other_dir = td.path().join("Shared");
    fs::create_dir_all(&other_dir).unwrap();
    fs::write(other_dir.join("foreign.txt"), b"foreign").unwrap();
    fs::write(other_dir.join("Extra.swift"), "struct Extra {}\n").unwrap();

    let proj_dir = td.path().join("SyncPhase.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    let pbx_path = proj_dir.join("project.pbxproj");
    fs::write(
        &pbx_path,
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		PROJ = { isa = PBXProject; buildConfigurationList = CL_P; mainGroup = MG; targets = (TGT); };
		CL_P = { isa = XCConfigurationList; buildConfigurations = (BC_P); defaultConfigurationName = Debug; };
		BC_P = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
		MG = { isa = PBXGroup; children = (SG_APP, SG_OTHER, PROD); sourceTree = "<group>"; };
		PROD = { isa = PBXFileReference; explicitFileType = wrapper.application; path = SyncPhase.app; sourceTree = BUILT_PRODUCTS_DIR; };
		SG_APP = {
			isa = PBXFileSystemSynchronizedRootGroup;
			path = App;
			sourceTree = "<group>";
			exceptions = (EX_BF, EX_BP_RES);
		};
		EX_BF = {
			isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
			target = TGT;
			membershipExceptions = (
				Resources/payload.deb,
				Resources/excluded_only.txt,
			);
		};
		EX_BP_RES = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_RES;
			membershipExceptions = (
				Resources/payload.deb,
			);
		};
		SG_OTHER = {
			isa = PBXFileSystemSynchronizedRootGroup;
			path = Shared;
			sourceTree = "<group>";
			exceptions = (EX_BP_FOREIGN_RES, EX_BP_FOREIGN_SRC);
		};
		EX_BP_FOREIGN_RES = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_RES;
			membershipExceptions = (
				foreign.txt,
			);
		};
		EX_BP_FOREIGN_SRC = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_SRC;
			membershipExceptions = (
				Extra.swift,
			);
			additionalCompilerFlagsByRelativePath = {
				Extra.swift = "-DEXTRA_FLAG";
			};
		};
		TGT = {
			isa = PBXNativeTarget;
			name = SyncPhase;
			productName = SyncPhase;
			productType = "com.apple.product-type.application";
			productReference = PROD;
			buildConfigurationList = CL_T;
			buildPhases = (PH_SRC, PH_RES);
			fileSystemSynchronizedGroups = (SG_APP);
		};
		CL_T = { isa = XCConfigurationList; buildConfigurations = (BC_T); defaultConfigurationName = Debug; };
		BC_T = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = SyncPhase; PRODUCT_BUNDLE_IDENTIFIER = com.example.syncphase; }; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = (); };
		PH_RES = { isa = PBXResourcesBuildPhase; files = (); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();

    let proj = PbxProject::parse_xcodeproj(&proj_dir, "Debug").unwrap();
    let t = proj.targets.iter().find(|t| t.name == "SyncPhase").unwrap();
    let res_names: Vec<String> = t
        .resources
        .iter()
        .filter_map(|r| match r {
            PbxResourceItem::BundleFile(p) => {
                p.file_name().and_then(|n| n.to_str()).map(str::to_string)
            }
            _ => None,
        })
        .collect();
    assert!(
        res_names.iter().any(|n| n == "payload.deb"),
        "buildPhase exception must override BuildFileExceptionSet exclusion: {res_names:?}"
    );
    assert!(
        res_names.iter().any(|n| n == "normal.txt"),
        "normal owned resource stays included: {res_names:?}"
    );
    assert!(
        res_names.iter().any(|n| n == "foreign.txt"),
        "buildPhase exception from non-owned sync group must be included: {res_names:?}"
    );
    assert!(
        !res_names.iter().any(|n| n == "excluded_only.txt"),
        "file excluded only via BuildFileExceptionSet must stay excluded: {res_names:?}"
    );
    let extra_src = t
        .sources
        .iter()
        .find(|s| s.path.file_name().and_then(|n| n.to_str()) == Some("Extra.swift"))
        .expect("PBXSourcesBuildPhase membership exception must include Extra.swift");
    assert_eq!(extra_src.compiler_flags, vec!["-DEXTRA_FLAG"]);
}

#[cfg(unix)]
#[test]
fn sync_group_nested_swiftpm_package_rejects_escaping_symlink() {
    let td = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("host_secret.txt");
    fs::write(&secret, b"top-secret").unwrap();

    let repo = td.path().join("repo");
    let pkg = repo.join("App/Packages/MiniKit");
    fs::create_dir_all(pkg.join("Sources/MiniKit")).unwrap();
    fs::write(repo.join("App/Main.swift"), "struct Main {}\n").unwrap();
    fs::write(pkg.join("Package.swift"), "// swift-tools-version: 5.9\n").unwrap();
    fs::write(pkg.join("Sources/MiniKit/Lib.swift"), "public let a = 1\n").unwrap();
    std::os::unix::fs::symlink(&secret, pkg.join("Sources/MiniKit/escape.txt")).unwrap();

    let proj_dir = repo.join("EscapeApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		PROJ = { isa = PBXProject; buildConfigurationList = CL_P; mainGroup = MG; targets = (TGT); };
		CL_P = { isa = XCConfigurationList; buildConfigurations = (BC_P); defaultConfigurationName = Debug; };
		BC_P = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
		MG = { isa = PBXGroup; children = (SG_APP, PROD); sourceTree = "<group>"; };
		PROD = { isa = PBXFileReference; explicitFileType = wrapper.application; path = EscapeApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		SG_APP = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
		TGT = {
			isa = PBXNativeTarget;
			name = EscapeApp;
			productName = EscapeApp;
			productType = "com.apple.product-type.application";
			productReference = PROD;
			buildConfigurationList = CL_T;
			buildPhases = (PH_SRC, PH_RES);
			fileSystemSynchronizedGroups = (SG_APP);
		};
		CL_T = { isa = XCConfigurationList; buildConfigurations = (BC_T); defaultConfigurationName = Debug; };
		BC_T = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = EscapeApp; PRODUCT_BUNDLE_IDENTIFIER = com.example.escape; }; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = (); };
		PH_RES = { isa = PBXResourcesBuildPhase; files = (); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();

    let err = PbxProject::parse_xcodeproj(&proj_dir, "Debug")
        .expect_err("host-escaping symlink inside nested SwiftPM package folder must be rejected");
    assert!(
        err.to_string().contains("resolves outside source_root"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn sync_build_phase_frameworks_rejects_local_non_xcf_and_copy_files_checks_xcf_dst_spec() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let vendor = repo.join("Vendor");
    fs::create_dir_all(vendor.join("Good.xcframework")).unwrap();
    fs::create_dir_all(vendor.join("BadDest.xcframework")).unwrap();
    fs::create_dir_all(vendor.join("Security.framework")).unwrap();
    fs::write(vendor.join("libcustom.a"), b"!<arch>\n").unwrap();
    fs::write(vendor.join("libhelper.dylib"), b"dylib").unwrap();
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::write(repo.join("App/Main.swift"), "struct Main {}\n").unwrap();

    let proj_dir = repo.join("SyncFw.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		PROJ = { isa = PBXProject; buildConfigurationList = CL_P; mainGroup = MG; targets = (TGT); };
		CL_P = { isa = XCConfigurationList; buildConfigurations = (BC_P); defaultConfigurationName = Debug; };
		BC_P = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
		MG = { isa = PBXGroup; children = (SG_APP, SG_VENDOR, PROD); sourceTree = "<group>"; };
		PROD = { isa = PBXFileReference; explicitFileType = wrapper.application; path = SyncFw.app; sourceTree = BUILT_PRODUCTS_DIR; };
		SG_APP = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
		SG_VENDOR = {
			isa = PBXFileSystemSynchronizedRootGroup;
			path = Vendor;
			sourceTree = "<group>";
			exceptions = (EX_FW, EX_COPY_OK, EX_COPY_BAD_SPEC, EX_COPY_BAD_PATH);
		};
		EX_FW = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_FW;
			membershipExceptions = (
				Good.xcframework,
				Security.framework,
				libcustom.a,
				libhelper.dylib,
			);
		};
		EX_COPY_OK = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_EMB_OK;
			membershipExceptions = ( Good.xcframework );
		};
		EX_COPY_BAD_SPEC = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_EMB_RES;
			membershipExceptions = ( BadDest.xcframework );
		};
		EX_COPY_BAD_PATH = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_EMB_SUB;
			membershipExceptions = ( BadDest.xcframework );
		};
		TGT = {
			isa = PBXNativeTarget;
			name = SyncFw;
			productName = SyncFw;
			productType = "com.apple.product-type.application";
			productReference = PROD;
			buildConfigurationList = CL_T;
			buildPhases = (PH_SRC, PH_FW, PH_EMB_OK, PH_EMB_RES, PH_EMB_SUB);
			fileSystemSynchronizedGroups = (SG_APP);
		};
		CL_T = { isa = XCConfigurationList; buildConfigurations = (BC_T); defaultConfigurationName = Debug; };
		BC_T = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = SyncFw; PRODUCT_BUNDLE_IDENTIFIER = com.example.syncfw; }; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = (); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = (); };
		PH_EMB_OK = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = (); };
		PH_EMB_RES = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 7; files = (); };
		PH_EMB_SUB = { isa = PBXCopyFilesBuildPhase; dstPath = "Sub"; dstSubfolderSpec = 10; files = (); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();

    let proj = PbxProject::parse_xcodeproj(&proj_dir, "Debug").unwrap();
    let t = proj.targets.iter().find(|t| t.name == "SyncFw").unwrap();

    // Local `.xcframework` in `PBXFrameworksBuildPhase` and `dstSubfolderSpec = 10, dstPath = ""`
    // is linked and embedded.
    assert!(t
        .xcframeworks
        .iter()
        .any(|p| p.ends_with("Good.xcframework")));
    assert!(t
        .embedded_xcframeworks
        .iter()
        .any(|p| p.ends_with("Good.xcframework")));

    // `.xcframework` copied to Resources (`dstSubfolderSpec = 7`) or non-empty `dstPath` MUST NOT
    // be embedded into `Frameworks/`, and MUST record `copy-files` unsupported inputs.
    assert!(
        !t.embedded_xcframeworks
            .iter()
            .any(|p| p.ends_with("BadDest.xcframework")),
        "BadDest.xcframework with non-Frameworks destination must not be embedded: {:?}",
        t.embedded_xcframeworks
    );
    let bad_copy_count = proj
        .unsupported_inputs
        .iter()
        .filter(|u| u.category == "copy-files" && u.item.contains("BadDest.xcframework"))
        .count();
    assert_eq!(
        bad_copy_count, 2,
        "expected 2 copy-files unsupported inputs for BadDest.xcframework, got: {:?}",
        proj.unsupported_inputs
    );

    // Local `.framework`, `.a`, `.dylib` from synchronized folder MUST NEVER be misclassified as
    // SDK `system_frameworks` / `system_libraries` — they must fail closed.
    assert!(
        t.system_frameworks.is_empty(),
        "local synchronized .framework must not be misclassified as SDK system_frameworks: {:?}",
        t.system_frameworks
    );
    assert!(
        t.system_libraries.is_empty(),
        "local synchronized .a/.dylib must not be misclassified as SDK system_libraries: {:?}",
        t.system_libraries
    );
    for local_bin in ["Security.framework", "libcustom.a", "libhelper.dylib"] {
        assert!(
            proj.unsupported_inputs.iter().any(|u| {
                u.category == "synchronized-group-exception" && u.item.contains(local_bin)
            }),
            "expected fail-closed synchronized-group-exception for {local_bin}, got: {:?}",
            proj.unsupported_inputs
        );
    }
}

#[test]
fn synchronized_copy_files_phase_confines_bundle_resources_including_node_modules_and_build() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Repo");
    let outside = td.path().join("Outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "top-secret").unwrap();

    let payload = repo.join("SyncDir/Payload");
    fs::create_dir_all(payload.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(payload.join(".build")).unwrap();
    fs::write(repo.join("SyncDir/App.swift"), "struct App {}\n").unwrap();
    fs::write(payload.join("node_modules/pkg/index.js"), "ok").unwrap();
    fs::write(payload.join(".build/stamp.txt"), "ok").unwrap();

    let proj_dir = repo.join("SyncCopy.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 77;
	objects = {
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL_P;
			mainGroup = MG;
			targets = (TGT);
		};
		CL_P = { isa = XCConfigurationList; buildConfigurations = (BC_P); defaultConfigurationName = Debug; };
		BC_P = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
		MG = { isa = PBXGroup; children = (SG_APP, PROD); sourceTree = "<group>"; };
		PROD = { isa = PBXFileReference; explicitFileType = wrapper.application; path = SyncCopy.app; sourceTree = BUILT_PRODUCTS_DIR; };
		SG_APP = {
			isa = PBXFileSystemSynchronizedRootGroup;
			exceptions = (EX_COPY);
			path = SyncDir;
			sourceTree = "<group>";
		};
		EX_COPY = {
			isa = PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet;
			buildPhase = PH_COPY;
			membershipExceptions = ( Payload );
		};
		TGT = {
			isa = PBXNativeTarget;
			name = SyncCopy;
			productName = SyncCopy;
			productType = "com.apple.product-type.application";
			productReference = PROD;
			buildConfigurationList = CL_T;
			buildPhases = (PH_SRC, PH_COPY);
			fileSystemSynchronizedGroups = (SG_APP);
		};
		CL_T = { isa = XCConfigurationList; buildConfigurations = (BC_T); defaultConfigurationName = Debug; };
		BC_T = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = SyncCopy; PRODUCT_BUNDLE_IDENTIFIER = com.example.synccopy; }; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = (); };
		PH_COPY = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 7; files = (); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();

    // Positive control: in-repo `node_modules` and `.build` inside synchronized copy-files folder
    // pass confinement and populate `copy_files`.
    let proj_ok = PbxProject::parse_xcodeproj(&proj_dir, "Debug").unwrap();
    let t = proj_ok
        .targets
        .iter()
        .find(|t| t.name == "SyncCopy")
        .unwrap();
    assert!(
        t.copy_files.iter().any(|c| c.src.ends_with("Payload")),
        "expected Payload in copy_files: {:?}",
        t.copy_files
    );

    #[cfg(unix)]
    {
        let nm_escape = payload.join("node_modules/pkg/escape.txt");
        std::os::unix::fs::symlink(outside.join("secret.txt"), &nm_escape).unwrap();
        let err_nm = PbxProject::parse_xcodeproj(&proj_dir, "Debug").expect_err(
            "escaping symlink inside synchronized copy-files node_modules must fail closed",
        );
        assert!(
            format!("{err_nm:#}").contains("resolves outside source_root"),
            "expected confinement error for node_modules symlink, got: {err_nm:#}"
        );
        fs::remove_file(&nm_escape).unwrap();

        let build_escape = payload.join(".build/escape.txt");
        std::os::unix::fs::symlink(outside.join("secret.txt"), &build_escape).unwrap();
        let err_build = PbxProject::parse_xcodeproj(&proj_dir, "Debug")
            .expect_err("escaping symlink inside synchronized copy-files .build must fail closed");
        assert!(
            format!("{err_build:#}").contains("resolves outside source_root"),
            "expected confinement error for .build symlink, got: {err_build:#}"
        );
    }
}
