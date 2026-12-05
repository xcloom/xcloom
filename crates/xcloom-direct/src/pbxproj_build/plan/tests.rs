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
