use super::*;
#[cfg(target_os = "macos")]
use crate::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use crate::pbxproj_build::PbxProject;
use crate::spm_graph::StatHashCache;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_core::config::ApplePlatform;

#[allow(clippy::too_many_arguments)]
fn write_minimal_ios_app_xcodeproj(
    repo: &Path,
    extra_target_settings: &str,
    extra_objects: &str,
    extra_sources_phase_files: &str,
    extra_resources_phase_files: &str,
    extra_main_group_children: &str,
    extra_pkg_refs: &str,
    extra_pkg_prod_deps: &str,
    extra_fw_phase_files: &str,
) -> PathBuf {
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/App.swift"),
        "@main struct DemoApp { static func main() {} }\n",
    )
    .unwrap();
    let xp = repo.join("DemoApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA000001 = {{ isa = PBXBuildFile; fileRef = BB000001; }};
		BB000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		BB000002 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = DemoApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		CC000001 = {{
			isa = PBXGroup;
			children = (
				CC000002,
				CC000003,
				{extra_main_group_children}
			);
			sourceTree = "<group>";
		}};
		CC000002 = {{
			isa = PBXGroup;
			children = ( BB000001, );
			path = Sources;
			sourceTree = "<group>";
		}};
		CC000003 = {{
			isa = PBXGroup;
			children = ( BB000002, );
			name = Products;
			sourceTree = "<group>";
		}};
		DD000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AA000001, {extra_sources_phase_files} );
			runOnlyForDeploymentPostprocessing = 0;
		}};
		DD000002 = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( {extra_resources_phase_files} );
			runOnlyForDeploymentPostprocessing = 0;
		}};
		DD000003 = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = ( {extra_fw_phase_files} );
			runOnlyForDeploymentPostprocessing = 0;
		}};
		EE000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = FF000002;
			buildPhases = ( DD000001, DD000002, DD000003, );
			buildRules = ();
			dependencies = ();
			name = DemoApp;
			packageProductDependencies = ( {extra_pkg_prod_deps} );
			productName = DemoApp;
			productReference = BB000002;
			productType = "com.apple.product-type.application";
		}};
		FF000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( FF000010, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		FF000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( FF000020, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		FF000010 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				SDKROOT = iphoneos;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		FF000020 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = DemoApp;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.demoapp;
				GENERATE_INFOPLIST_FILE = YES;
				{extra_target_settings}
			}};
			name = Debug;
		}};
		00000001 = {{
			isa = PBXProject;
			buildConfigurationList = FF000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = CC000001;
			packageReferences = ( {extra_pkg_refs} );
			productRefGroup = CC000003;
			projectDirPath = "";
			projectRoot = "";
			targets = ( EE000001, );
		}};
		{extra_objects}
	}};
	rootObject = 00000001;
}}
"#
    );
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    xp
}

#[test]
fn bounded_pbxproj_and_manifest_reads_fail_closed_on_oversized_symlink_and_fifo() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("workspace");
    let app_dir = root.join("apps/sample");
    let xp = app_dir.join("Sample.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let app_canon = fs::canonicalize(&app_dir).unwrap();

    // 1. Oversized project.pbxproj fails closed cleanly.
    let big_pbx = xp.join("project.pbxproj");
    let f = fs::File::create(&big_pbx).unwrap();
    f.set_len(crate::pbxproj_build::MAX_PBXPROJ_BYTES as u64 + 1)
        .unwrap();
    drop(f);
    assert_eq!(
        infer_non_git_monorepo_root_from_pbxproj(&app_canon, &xp),
        None
    );

    // 2. Symlinked project.pbxproj fails closed cleanly.
    fs::remove_file(&big_pbx).unwrap();
    let pkg_dir = root.join("packages/SharedKit");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    let outside = td.path().join("outside.pbxproj");
    fs::write(
        &outside,
        "// !$*UTF8*$!\n{\nobjects = {\n  A1 = { isa = XCLocalSwiftPackageReference; relativePath = \"../../packages/SharedKit\"; };\n};\n}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, &big_pbx).unwrap();
        assert_eq!(
            infer_non_git_monorepo_root_from_pbxproj(&app_canon, &xp),
            None
        );
        fs::remove_file(&big_pbx).unwrap();

        // 3. FIFO project.pbxproj fails closed without hanging.
        xcloom_test_support::mkfifo(&big_pbx);
        let app_for_fifo = app_dir.clone();
        let xp_for_fifo = xp.clone();
        let resolved = xcloom_test_support::hang_guard(
            Duration::from_secs(30),
            "resolve_trusted_project_confine_root on FIFO project.pbxproj",
            move || resolve_trusted_project_confine_root(&app_for_fifo, &xp_for_fifo, None, false),
        );
        assert_eq!(resolved, app_canon);

        // 4. Missing Package.swift returns false; FIFO, symlinked, or oversized Package.swift in
        //    `local_spm_manifest_mentions_scheme` return true without hanging so preflight cannot
        //    emit a hard `UnknownScheme` error and lets `xcodebuild` decide instead.
        let empty_pkg = td.path().join("EmptyPkg");
        fs::create_dir_all(&empty_pkg).unwrap();
        assert!(!local_spm_manifest_mentions_scheme(
            &empty_pkg,
            "SomeScheme"
        ));

        let fifo_pkg = td.path().join("FifoPkg");
        fs::create_dir_all(&fifo_pkg).unwrap();
        xcloom_test_support::mkfifo(&fifo_pkg.join("Package.swift"));
        let fifo_pkg_clone = fifo_pkg.clone();
        let mentioned = xcloom_test_support::hang_guard(
            Duration::from_secs(30),
            "local_spm_manifest_mentions_scheme on FIFO Package.swift",
            move || local_spm_manifest_mentions_scheme(&fifo_pkg_clone, "SomeOtherScheme"),
        );
        assert!(
            mentioned,
            "FIFO Package.swift must fail safe (true) without hanging"
        );

        let sym_pkg = td.path().join("SymPkg");
        fs::create_dir_all(&sym_pkg).unwrap();
        let real_manifest = td.path().join("RealPackage.swift");
        fs::write(
            &real_manifest,
            "// swift-tools-version: 6.0\nlet name = \"SymScheme\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real_manifest, sym_pkg.join("Package.swift")).unwrap();
        assert!(
            local_spm_manifest_mentions_scheme(&sym_pkg, "SymScheme"),
            "symlinked Package.swift must return true so preflight falls back rather than throwing UnknownScheme"
        );

        let big_pkg = td.path().join("BigPkg");
        fs::create_dir_all(&big_pkg).unwrap();
        let big_f = fs::File::create(big_pkg.join("Package.swift")).unwrap();
        big_f.set_len(2 * 1024 * 1024 + 1).unwrap();
        drop(big_f);
        assert!(
            local_spm_manifest_mentions_scheme(&big_pkg, "BigScheme"),
            "oversized Package.swift must return true so preflight falls back rather than throwing UnknownScheme"
        );
    }
}

#[test]
fn non_xcassets_pbx_resource_asset_tags_odr_guard() {
    let td = tempfile::tempdir().unwrap();

    // Positive 1: untagged resource & empty `ASSET_TAGS = ()` pass preflight.
    let ok_repo = td.path().join("OkOdr");
    fs::create_dir_all(&ok_repo).unwrap();
    fs::write(ok_repo.join("level.json"), r#"{"level":1}"#).unwrap();
    fs::write(ok_repo.join("empty.json"), r#"{"level":0}"#).unwrap();
    write_minimal_ios_app_xcodeproj(
        &ok_repo,
        "",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = BB100001; };
        AA100002 = { isa = PBXBuildFile; fileRef = BB100002; settings = { ASSET_TAGS = (); }; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = text.json; path = level.json; sourceTree = "<group>"; };
        BB100002 = { isa = PBXFileReference; lastKnownFileType = text.json; path = empty.json; sourceTree = "<group>"; };
        "#,
        "",
        "AA100001, AA100002,",
        "BB100001, BB100002,",
        "",
        "",
        "",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &ok_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // Negative 1: non-.xcassets `.json` resource with `ASSET_TAGS = (level1,)` fails closed.
    let tagged_repo = td.path().join("TaggedOdr");
    fs::create_dir_all(&tagged_repo).unwrap();
    fs::write(tagged_repo.join("level1.json"), r#"{"level":1}"#).unwrap();
    write_minimal_ios_app_xcodeproj(
        &tagged_repo,
        "",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = BB100001; settings = { ASSET_TAGS = (level1,); }; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = text.json; path = level1.json; sourceTree = "<group>"; };
        "#,
        "",
        "AA100001,",
        "BB100001,",
        "",
        "",
        "",
    );
    let tagged_res = preflight_direct_macos_eligibility(
        &tagged_repo,
        None,
        "DemoApp",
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
            tagged_res,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("on-demand-resources")
                    && reason.contains("level1.json")
                    && reason.contains("level1")
        ),
        "expected fail-closed ODR fallback for tagged .json resource, got {tagged_res:?}"
    );

    // Positive 1b: On macOS (where `ENABLE_ON_DEMAND_RESOURCES` product default is `NO`), a
    // tagged resource does NOT falsely fall back unless `ENABLE_ON_DEMAND_RESOURCES = YES`.
    assert_eq!(
        preflight_direct_macos_eligibility(
            &tagged_repo,
            None,
            "DemoApp",
            ApplePlatform::MacOs,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // Negative 1b: `PBXSourcesBuildPhase` `.mlmodel` with `ASSET_TAGS = (mlpack,)` fails closed.
    let ml_repo = td.path().join("SourcesMlmodelOdr");
    fs::create_dir_all(&ml_repo).unwrap();
    fs::write(ml_repo.join("Classifier.mlmodel"), b"fake").unwrap();
    write_minimal_ios_app_xcodeproj(
        &ml_repo,
        "",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = BB100001; settings = { ASSET_TAGS = (mlpack,); }; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = file.mlmodel; path = Classifier.mlmodel; sourceTree = "<group>"; };
        "#,
        "AA100001,",
        "",
        "BB100001,",
        "",
        "",
        "",
    );
    let ml_res = preflight_direct_macos_eligibility(
        &ml_repo,
        None,
        "DemoApp",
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
            ml_res,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("on-demand-resources")
                    && reason.contains("Classifier.mlmodel")
                    && reason.contains("mlpack")
        ),
        "expected PBXSourcesBuildPhase .mlmodel ASSET_TAGS to fail closed, got {ml_res:?}"
    );

    // Negative 2: `ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES = NO` does NOT silence
    // non-.xcassets resource `ASSET_TAGS`.
    let actool_off_repo = td.path().join("ActoolOffOdr");
    fs::create_dir_all(&actool_off_repo).unwrap();
    fs::write(actool_off_repo.join("pack.data"), b"abc").unwrap();
    write_minimal_ios_app_xcodeproj(
        &actool_off_repo,
        "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES = NO;",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = BB100001; settings = { ASSET_TAGS = (packA,); }; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = file; path = pack.data; sourceTree = "<group>"; };
        "#,
        "",
        "AA100001,",
        "BB100001,",
        "",
        "",
        "",
    );
    let actool_off_res = preflight_direct_macos_eligibility(
        &actool_off_repo,
        None,
        "DemoApp",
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
            actool_off_res,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("on-demand-resources") && reason.contains("packA")
        ),
        "expected non-xcassets ASSET_TAGS to still fail closed when only actool ODR is NO, got {actool_off_res:?}"
    );

    // Negative 3: localized PBXVariantGroup resource with `ASSET_TAGS` fails closed.
    let var_repo = td.path().join("VariantOdr");
    fs::create_dir_all(var_repo.join("en.lproj")).unwrap();
    fs::write(var_repo.join("en.lproj/Guide.txt"), "hello").unwrap();
    write_minimal_ios_app_xcodeproj(
        &var_repo,
        "",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = VV100001; settings = { ASSET_TAGS = (guide,); }; };
        VV100001 = { isa = PBXVariantGroup; children = ( BB100001, ); name = Guide.txt; sourceTree = "<group>"; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = text; name = en; path = en.lproj/Guide.txt; sourceTree = "<group>"; };
        "#,
        "",
        "AA100001,",
        "VV100001,",
        "",
        "",
        "",
    );
    let var_res = preflight_direct_macos_eligibility(
        &var_repo,
        None,
        "DemoApp",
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
            var_res,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("on-demand-resources") && reason.contains("guide")
        ),
        "expected localized variant resource ASSET_TAGS to fail closed, got {var_res:?}"
    );

    // Positive 2: explicit `ENABLE_ON_DEMAND_RESOURCES = NO` disables ODR asset packs cleanly.
    let odr_off_repo = td.path().join("OdrExplicitOff");
    fs::create_dir_all(&odr_off_repo).unwrap();
    fs::write(odr_off_repo.join("level1.json"), r#"{"level":1}"#).unwrap();
    write_minimal_ios_app_xcodeproj(
        &odr_off_repo,
        "ENABLE_ON_DEMAND_RESOURCES = NO;",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = BB100001; settings = { ASSET_TAGS = (level1,); }; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = text.json; path = level1.json; sourceTree = "<group>"; };
        "#,
        "",
        "AA100001,",
        "BB100001,",
        "",
        "",
        "",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &odr_off_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // Positive 3: `EXCLUDED_SOURCE_FILE_NAMES` excluding the tagged resource stays eligible.
    let excl_repo = td.path().join("OdrExcluded");
    fs::create_dir_all(&excl_repo).unwrap();
    fs::write(excl_repo.join("level1.json"), r#"{"level":1}"#).unwrap();
    write_minimal_ios_app_xcodeproj(
        &excl_repo,
        "EXCLUDED_SOURCE_FILE_NAMES = \"level1.json\";",
        r#"
        AA100001 = { isa = PBXBuildFile; fileRef = BB100001; settings = { ASSET_TAGS = (level1,); }; };
        BB100001 = { isa = PBXFileReference; lastKnownFileType = text.json; path = level1.json; sourceTree = "<group>"; };
        "#,
        "",
        "AA100001,",
        "BB100001,",
        "",
        "",
        "",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &excl_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // Negative 4: XcodeGen `resourceTags` fails closed; optional missing path, excluded directory
    // entries, and empty `[""]` tags stay Eligible.
    let xg_repo = td.path().join("XcodeGenOdr");
    fs::create_dir_all(xg_repo.join("Sources")).unwrap();
    fs::create_dir_all(xg_repo.join("Resources")).unwrap();
    fs::write(
        xg_repo.join("Sources/App.swift"),
        "@main struct XgApp { static func main() {} }\n",
    )
    .unwrap();
    fs::write(xg_repo.join("Resources/level1.json"), "{}").unwrap();
    fs::write(
        xg_repo.join("project.yml"),
        "name: XgApp\ntargets:\n  XgApp:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources:\n      - path: Sources\n      - path: Resources/level1.json\n        buildPhase: resources\n        resourceTags:\n          - level1\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.xgapp\n",
    )
    .unwrap();
    let xg_res = preflight_direct_macos_eligibility(
        &xg_repo,
        None,
        "XgApp",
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
            xg_res,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("on-demand-resources") && reason.contains("level1")
        ),
        "expected XcodeGen resourceTags to fail closed, got {xg_res:?}"
    );

    // Positive 4: XcodeGen optional missing path, excluded directory files, and empty `""` tag
    // do not emit false-positive `[on-demand-resources]`.
    let xg_ok = td.path().join("XcodeGenOdrBenign");
    fs::create_dir_all(xg_ok.join("Sources")).unwrap();
    fs::create_dir_all(xg_ok.join("TaggedDir")).unwrap();
    fs::write(
        xg_ok.join("Sources/App.swift"),
        "@main struct XgOk { static func main() {} }\n",
    )
    .unwrap();
    fs::write(xg_ok.join("TaggedDir/ignored.json"), "{}").unwrap();
    fs::write(xg_ok.join("TaggedDir/empty_tag.json"), "{}").unwrap();
    fs::write(
        xg_ok.join("project.yml"),
        r#"name: XgOk
targets:
  XgOk:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: Sources
      - path: MissingOptional.json
        optional: true
        buildPhase: resources
        resourceTags: [optTag]
      - path: TaggedDir
        buildPhase: resources
        excludes:
          - "*.json"
        resourceTags: [exclTag]
      - path: TaggedDir/empty_tag.json
        buildPhase: resources
        resourceTags: [""]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.xgok
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_eligibility(
            &xg_ok,
            None,
            "XgOk",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );
}

#[test]
fn spm_ib_packages_are_eligible_in_preflight_for_app_library_and_standalone_test_targets() {
    let td = tempfile::tempdir().unwrap();

    // 1. Local SwiftPM package with explicit `sources: ["Src"]` and sibling `.xib` passes
    //    auto preflight now that macOS Direct compiles SwiftPM `.xib`/`.storyboard` via `ibtool`.
    let exp_repo = td.path().join("SpmExplicitSourcesIb");
    let exp_pkg = exp_repo.join("IBLib");
    fs::create_dir_all(exp_pkg.join("Lib/Src")).unwrap();
    fs::create_dir_all(exp_pkg.join("Lib/Res")).unwrap();
    fs::write(exp_pkg.join("Lib/Src/A.swift"), "public struct A {}\n").unwrap();
    fs::write(exp_pkg.join("Lib/Res/ProfileView.xib"), "<document/>").unwrap();
    fs::write(
        exp_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "IBLib",
    platforms: [.iOS(.v17)],
    products: [.library(name: "IBLib", targets: ["IBLib"])],
    targets: [.target(name: "IBLib", path: "Lib", sources: ["Src"])]
)
"#,
    )
    .unwrap();
    write_minimal_ios_app_xcodeproj(
        &exp_repo,
        "",
        r#"
        AA200001 = { isa = PBXBuildFile; productRef = PP200001; };
        PP200001 = { isa = XCSwiftPackageProductDependency; package = RR200001; productName = IBLib; };
        RR200001 = { isa = XCLocalSwiftPackageReference; relativePath = IBLib; };
        "#,
        "",
        "",
        "",
        "RR200001,",
        "PP200001,",
        "AA200001,",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &exp_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // 2. Transitive local `.package(path: ...)` with localized `.storyboard` is also Eligible.
    let trans_repo = td.path().join("SpmTransitiveStoryboard");
    let pkg_a = trans_repo.join("PkgA");
    let pkg_b = trans_repo.join("PkgB");
    fs::create_dir_all(pkg_a.join("Sources/PkgA")).unwrap();
    fs::create_dir_all(pkg_b.join("Sources/PkgB/Base.lproj")).unwrap();
    fs::write(
        pkg_a.join("Sources/PkgA/A.swift"),
        "import PkgB\npublic struct A {}\n",
    )
    .unwrap();
    fs::write(pkg_b.join("Sources/PkgB/B.swift"), "public struct B {}\n").unwrap();
    fs::write(
        pkg_b.join("Sources/PkgB/Base.lproj/Main.storyboard"),
        "<document/>",
    )
    .unwrap();
    fs::write(
        pkg_a.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "PkgA",
    platforms: [.iOS(.v17)],
    products: [.library(name: "PkgA", targets: ["PkgA"])],
    dependencies: [.package(path: "../PkgB")],
    targets: [.target(name: "PkgA", dependencies: [.product(name: "PkgB", package: "PkgB")])]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_b.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "PkgB",
    platforms: [.iOS(.v17)],
    products: [.library(name: "PkgB", targets: ["PkgB"])],
    targets: [.target(name: "PkgB")]
)
"#,
    )
    .unwrap();
    write_minimal_ios_app_xcodeproj(
        &trans_repo,
        "",
        r#"
        AA200001 = { isa = PBXBuildFile; productRef = PP200001; };
        PP200001 = { isa = XCSwiftPackageProductDependency; package = RR200001; productName = PkgA; };
        RR200001 = { isa = XCLocalSwiftPackageReference; relativePath = PkgA; };
        "#,
        "",
        "",
        "",
        "RR200001,",
        "PP200001,",
        "AA200001,",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &trans_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // 3. Remote SwiftPM checkout containing `Sources/RemoteUIKit/Panel.xib` is Eligible.
    let sp_dir = td.path().join("SourcePackages");
    let remote_pkg = sp_dir.join("checkouts/remote-ui-kit");
    fs::create_dir_all(remote_pkg.join("Sources/RemoteUIKit")).unwrap();
    fs::write(
        remote_pkg.join("Sources/RemoteUIKit/Panel.swift"),
        "public struct Panel {}\n",
    )
    .unwrap();
    fs::write(
        remote_pkg.join("Sources/RemoteUIKit/Panel.xib"),
        "<document/>",
    )
    .unwrap();
    fs::write(
        remote_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "RemoteUIKit",
    platforms: [.iOS(.v17)],
    products: [.library(name: "RemoteUIKit", targets: ["RemoteUIKit"])],
    targets: [.target(name: "RemoteUIKit")]
)
"#,
    )
    .unwrap();
    let remote_repo = td.path().join("RemoteIbApp");
    write_minimal_ios_app_xcodeproj(
        &remote_repo,
        "",
        r#"
        AA300001 = { isa = PBXBuildFile; productRef = PP300001; };
        PP300001 = { isa = XCSwiftPackageProductDependency; package = RR300001; productName = RemoteUIKit; };
        RR300001 = { isa = XCRemoteSwiftPackageReference; repositoryURL = "https://github.com/example/remote-ui-kit.git"; requirement = { kind = upToNextMajorVersion; minimumVersion = 1.0.0; }; };
        "#,
        "",
        "",
        "",
        "RR300001,",
        "PP300001,",
        "AA300001,",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &remote_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            std::slice::from_ref(&sp_dir),
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // 4. Standalone Package.swift: `.xib` in BOTH library targets AND `.testTarget`s is Eligible
    //    for build and test preflight now that both `build_spm_resource_bundle` and
    //    `stage_spm_test_resource_bundle` compile IB via CAS-cached `ibtool`.
    let solo_lib_ib = td.path().join("SoloLibIbPkg");
    fs::create_dir_all(solo_lib_ib.join("Sources/SoloLib")).unwrap();
    fs::create_dir_all(solo_lib_ib.join("Tests/SoloLibTests")).unwrap();
    fs::write(
        solo_lib_ib.join("Sources/SoloLib/Lib.swift"),
        "public struct Lib {}\n",
    )
    .unwrap();
    fs::write(solo_lib_ib.join("Sources/SoloLib/Card.xib"), "<document/>").unwrap();
    fs::write(
        solo_lib_ib.join("Tests/SoloLibTests/SoloLibTests.swift"),
        "import XCTest\nfinal class SoloLibTests: XCTestCase {}\n",
    )
    .unwrap();
    fs::write(
        solo_lib_ib.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SoloLibIbPkg",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "SoloLib", targets: ["SoloLib"])],
    targets: [
        .target(name: "SoloLib"),
        .testTarget(name: "SoloLibTests", dependencies: ["SoloLib"])
    ]
)
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_eligibility(
            &solo_lib_ib,
            None,
            "SoloLib",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::SwiftPackage,
        }
    );
    assert_eq!(
        preflight_direct_macos_test_eligibility_with_filters(
            &solo_lib_ib,
            None,
            "SoloLibTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::SwiftPackage,
        }
    );

    let solo_test_ib = td.path().join("SoloTestIbPkg");
    fs::create_dir_all(solo_test_ib.join("Sources/SoloLib")).unwrap();
    fs::create_dir_all(solo_test_ib.join("Tests/SoloLibTests")).unwrap();
    fs::write(
        solo_test_ib.join("Sources/SoloLib/Lib.swift"),
        "public struct Lib {}\n",
    )
    .unwrap();
    fs::write(
        solo_test_ib.join("Tests/SoloLibTests/SoloLibTests.swift"),
        "import XCTest\nfinal class SoloLibTests: XCTestCase {}\n",
    )
    .unwrap();
    fs::write(
        solo_test_ib.join("Tests/SoloLibTests/TestFixture.xib"),
        "<document/>",
    )
    .unwrap();
    fs::write(
        solo_test_ib.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SoloTestIbPkg",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "SoloLib", targets: ["SoloLib"])],
    targets: [
        .target(name: "SoloLib"),
        .testTarget(name: "SoloLibTests", dependencies: ["SoloLib"])
    ]
)
"#,
    )
    .unwrap();
    for scheme in ["SoloLibTests", ""] {
        assert_eq!(
            preflight_direct_macos_test_eligibility_with_filters(
                &solo_test_ib,
                None,
                scheme,
                ApplePlatform::IosSimulator,
                &[],
                true,
                None,
                &[],
            ),
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::SwiftPackage,
            },
            "expected standalone test preflight (scheme={scheme:?}) to be Eligible with direct .xib in .testTarget"
        );
    }
}

#[test]
fn sync_folder_asset_tags_by_relative_path_odr_guard_respects_setting_membership_and_target() {
    let write_sync_project = |dir: &Path,
                              extra_demo_settings: &str,
                              demo_exc_body: &str,
                              sibling_exc_body: &str| {
        fs::create_dir_all(dir.join("AppSync/Levels")).unwrap();
        fs::create_dir_all(dir.join("AppSync/en.lproj")).unwrap();
        fs::write(
            dir.join("AppSync/App.swift"),
            "@main struct DemoApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(dir.join("AppSync/Levels/level1.json"), r#"{"level":1}"#).unwrap();
        fs::write(
            dir.join("AppSync/en.lproj/Banner.json"),
            r#"{"title":"hi"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("AppSync/ExcludedPack.json"),
            r#"{"excluded":true}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.join("Sibling")).unwrap();
        fs::write(
            dir.join("Sibling/Main.swift"),
            "@main struct SiblingApp { static func main() {} }\n",
        )
        .unwrap();
        let xp = dir.join("SyncOdr.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 77;
	objects = {{
		BB000002 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = DemoApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		BB000003 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SiblingApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		BB000004 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Main.swift; sourceTree = "<group>"; }};
		AA000004 = {{ isa = PBXBuildFile; fileRef = BB000004; }};
		SG000001 = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			exceptions = (
				EX000001,
				EX000002,
			);
			path = AppSync;
			sourceTree = "<group>";
		}};
		EX000001 = {{
			isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
			target = TT000001;
			{demo_exc_body}
		}};
		EX000002 = {{
			isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
			target = TT000002;
			{sibling_exc_body}
		}};
		CC000001 = {{
			isa = PBXGroup;
			children = (
				SG000001,
				CC000003,
				CC000002,
			);
			sourceTree = "<group>";
		}};
		CC000002 = {{
			isa = PBXGroup;
			children = (
				BB000002,
				BB000003,
			);
			name = Products;
			sourceTree = "<group>";
		}};
		CC000003 = {{
			isa = PBXGroup;
			children = (
				BB000004,
			);
			path = Sibling;
			sourceTree = "<group>";
		}};
		DD000001 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		DD000002 = {{ isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		DD000003 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (AA000004,); runOnlyForDeploymentPostprocessing = 0; }};
		TT000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CF000001;
			buildPhases = (DD000001, DD000002);
			buildRules = ();
			dependencies = ();
			fileSystemSynchronizedGroups = (SG000001,);
			name = DemoApp;
			productName = DemoApp;
			productReference = BB000002;
			productType = "com.apple.product-type.application";
		}};
		TT000002 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CF000003;
			buildPhases = (DD000003,);
			buildRules = ();
			dependencies = ();
			name = SiblingApp;
			productName = SiblingApp;
			productReference = BB000003;
			productType = "com.apple.product-type.application";
		}};
		PP000001 = {{
			isa = PBXProject;
			buildConfigurationList = CF000002;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = CC000001;
			productRefGroup = CC000002;
			targets = (TT000001, TT000002);
		}};
		CF000001 = {{ isa = XCConfigurationList; buildConfigurations = (BC000001,); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		CF000002 = {{ isa = XCConfigurationList; buildConfigurations = (BC000002,); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		CF000003 = {{ isa = XCConfigurationList; buildConfigurations = (BC000003,); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		BC000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				{extra_demo_settings}
			}};
			name = Debug;
		}};
		BC000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
			}};
			name = Debug;
		}};
		BC000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.sibling;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
	}};
	rootObject = PP000001;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    };

    let td = tempfile::tempdir().unwrap();

    // (a) Synchronized group with `assetTagsByRelativePath` + default `ENABLE_ON_DEMAND_RESOURCES`
    //     (iOS application default is YES) -> Fallback (`[on-demand-resources]`).
    let dir_default = td.path().join("SyncOdrDefault");
    write_sync_project(
        &dir_default,
        "",
        r#"assetTagsByRelativePath = { "Levels/level1.json" = (level1,); };"#,
        "",
    );
    let res_default = preflight_direct_macos_eligibility(
        &dir_default,
        None,
        "DemoApp",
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
            res_default,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("[on-demand-resources]")
                    && reason.contains("level1.json")
                    && reason.contains("level1")
        ),
        "sync group with assetTagsByRelativePath and default ODR must fail closed, got {res_default:?}"
    );

    // (b) Same project with `ENABLE_ON_DEMAND_RESOURCES = NO` -> Eligible.
    let dir_off = td.path().join("SyncOdrDisabled");
    write_sync_project(
        &dir_off,
        "ENABLE_ON_DEMAND_RESOURCES = NO;",
        r#"assetTagsByRelativePath = { "Levels/level1.json" = (level1,); };"#,
        "",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &dir_off,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // (c) Tags on a non-selected sibling target (`EX000002`, targeting `SiblingApp`) -> `DemoApp`
    //     remains Eligible, while selecting `SiblingApp` (inverse inclusion) fails closed!
    let dir_sibling = td.path().join("SyncOdrSibling");
    write_sync_project(
        &dir_sibling,
        "",
        "",
        r#"membershipExceptions = ( "Levels/level1.json", ); assetTagsByRelativePath = { "Levels/level1.json" = (pack_b,); };"#,
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &dir_sibling,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
    let res_sib = preflight_direct_macos_eligibility(
        &dir_sibling,
        None,
        "SiblingApp",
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
            res_sib,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("[on-demand-resources]")
                    && reason.contains("level1.json")
                    && reason.contains("pack_b")
        ),
        "inverse sync exception set with assetTagsByRelativePath on active SiblingApp must fail closed, got {res_sib:?}"
    );

    // (d) Tagged file excluded from `DemoApp` via `membershipExceptions` does not false-positive.
    let dir_excl = td.path().join("SyncOdrExcluded");
    write_sync_project(
        &dir_excl,
        "",
        r#"membershipExceptions = ( "ExcludedPack.json", ); assetTagsByRelativePath = { "ExcludedPack.json" = (unused_tag,); };"#,
        "",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &dir_excl,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // (e) Ancestor folder tag, `.lproj` folder tag, Xcode `"/Localized: <name>"` &
    //     `"/Localized/<name>"` reference IDs, unmatched/unknown key prefixes, and non-dict
    //     `assetTagsByRelativePath` all fail closed with `[on-demand-resources]`.
    for (label, exc_body, expected_needles) in [
        (
            "ancestor_folder",
            r#"assetTagsByRelativePath = { "Levels" = (folder_pack,); };"#,
            vec!["[on-demand-resources]", "level1.json", "folder_pack"],
        ),
        (
            "lproj_folder",
            r#"assetTagsByRelativePath = { "en.lproj" = (en_pack,); };"#,
            vec!["[on-demand-resources]", "Banner.json", "en_pack"],
        ),
        (
            "localized_colon_ref_id",
            r#"assetTagsByRelativePath = { "/Localized: Banner.json" = (loc_colon,); };"#,
            vec!["[on-demand-resources]", "Banner.json", "loc_colon"],
        ),
        (
            "localized_slash_ref_id",
            r#"assetTagsByRelativePath = { "/Localized/Banner.json" = (loc_slash,); };"#,
            vec!["[on-demand-resources]", "Banner.json", "loc_slash"],
        ),
        (
            "unmatched_unknown_prefix",
            r#"assetTagsByRelativePath = { "/UnknownRef: Secret.json" = (mystery_pack,); };"#,
            vec![
                "[on-demand-resources]",
                "unmatched assetTagsByRelativePath",
                "/UnknownRef: Secret.json",
                "mystery_pack",
            ],
        ),
        (
            "non_dict_asset_tags",
            r#"assetTagsByRelativePath = "bogus_scalar";"#,
            vec![
                "[on-demand-resources]",
                "non-dictionary assetTagsByRelativePath",
            ],
        ),
    ] {
        let case_dir = td.path().join(format!("SyncOdr_{label}"));
        write_sync_project(&case_dir, "", exc_body, "");
        let res = preflight_direct_macos_eligibility(
            &case_dir,
            None,
            "DemoApp",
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
                res,
                DirectAutoPreflight::Fallback { ref reason }
                    if expected_needles.iter().all(|n| reason.contains(n))
            ),
            "{label}: expected Fallback containing {expected_needles:?}, got {res:?}"
        );
    }

    // (f) Non-application product type (`com.apple.product-type.framework` dependency of an iOS
    //     application, where `ENABLE_ON_DEMAND_RESOURCES` defaults to `NO`): passes when unset,
    //     fails closed when explicitly enabled (`ENABLE_ON_DEMAND_RESOURCES = YES`).
    let write_app_with_sync_framework = |dir: &Path, extra_fw_settings: &str, fw_exc_body: &str| {
        fs::create_dir_all(dir.join("App")).unwrap();
        fs::write(
            dir.join("App/App.swift"),
            "@main struct HostApp { static func main() {} }\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("FwSync/Levels")).unwrap();
        fs::write(dir.join("FwSync/Fw.swift"), "public struct Fw {}\n").unwrap();
        fs::write(dir.join("FwSync/Levels/level1.json"), r#"{"level":1}"#).unwrap();
        let xp = dir.join("SyncFwOdr.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 77;
	objects = {{
		BB000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		BB000002 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = HostApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		BB000003 = {{ isa = PBXFileReference; explicitFileType = wrapper.framework; includeInIndex = 0; path = SyncFw.framework; sourceTree = BUILT_PRODUCTS_DIR; }};
		AA000001 = {{ isa = PBXBuildFile; fileRef = BB000001; }};
		SG000001 = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			exceptions = (EX000001,);
			path = FwSync;
			sourceTree = "<group>";
		}};
		EX000001 = {{
			isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
			target = TT000002;
			{fw_exc_body}
		}};
		CC000001 = {{ isa = PBXGroup; children = (CC000003, SG000001, CC000002); sourceTree = "<group>"; }};
		CC000002 = {{ isa = PBXGroup; children = (BB000002, BB000003); name = Products; sourceTree = "<group>"; }};
		CC000003 = {{ isa = PBXGroup; children = (BB000001,); path = App; sourceTree = "<group>"; }};
		DD000001 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (AA000001,); runOnlyForDeploymentPostprocessing = 0; }};
		DD000002 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		DD000003 = {{ isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		PX000001 = {{ isa = PBXContainerItemProxy; containerPortal = PP000001; proxyType = 1; remoteGlobalIDString = TT000002; remoteInfo = SyncFw; }};
		TD000001 = {{ isa = PBXTargetDependency; target = TT000002; targetProxy = PX000001; }};
		TT000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CF000001;
			buildPhases = (DD000001,);
			buildRules = ();
			dependencies = (TD000001,);
			name = HostApp;
			productName = HostApp;
			productReference = BB000002;
			productType = "com.apple.product-type.application";
		}};
		TT000002 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CF000003;
			buildPhases = (DD000002, DD000003);
			buildRules = ();
			dependencies = ();
			fileSystemSynchronizedGroups = (SG000001,);
			name = SyncFw;
			productName = SyncFw;
			productReference = BB000003;
			productType = "com.apple.product-type.framework";
		}};
		PP000001 = {{
			isa = PBXProject;
			buildConfigurationList = CF000002;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = CC000001;
			productRefGroup = CC000002;
			targets = (TT000001, TT000002);
		}};
		CF000001 = {{ isa = XCConfigurationList; buildConfigurations = (BC000001,); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		CF000002 = {{ isa = XCConfigurationList; buildConfigurations = (BC000002,); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		CF000003 = {{ isa = XCConfigurationList; buildConfigurations = (BC000003,); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		BC000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.hostapp;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		BC000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
			}};
			name = Debug;
		}};
		BC000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.syncfw;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				{extra_fw_settings}
			}};
			name = Debug;
		}};
	}};
	rootObject = PP000001;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    };
    let dir_fw_default = td.path().join("SyncOdrFrameworkDefault");
    write_app_with_sync_framework(
        &dir_fw_default,
        "",
        r#"assetTagsByRelativePath = { "Levels/level1.json" = (fw_pack,); };"#,
    );
    // Use `untrusted_pr = true` (disabling Layer 2 hybrid delegation of dependency targets) so
    // any issue on `SyncFw` surfaces directly instead of delegating to `xcodebuild -target`.
    assert_eq!(
        preflight_direct_macos_eligibility(
            &dir_fw_default,
            None,
            "HostApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "framework target with default ENABLE_ON_DEMAND_RESOURCES=NO must stay Eligible"
    );
    let dir_fw_yes = td.path().join("SyncOdrFrameworkYes");
    write_app_with_sync_framework(
        &dir_fw_yes,
        "ENABLE_ON_DEMAND_RESOURCES = YES;",
        r#"assetTagsByRelativePath = { "Levels/level1.json" = (fw_pack,); };"#,
    );
    let res_fw_yes = preflight_direct_macos_eligibility(
        &dir_fw_yes,
        None,
        "HostApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        true,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            res_fw_yes,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("[on-demand-resources]") && reason.contains("fw_pack")
        ),
        "framework target with explicit ENABLE_ON_DEMAND_RESOURCES=YES must fail closed, got {res_fw_yes:?}"
    );

    // (g) Real Xcode `/Localized/<rel>` and `/Localized: <rel>` `membershipExceptions` are
    //     modeled accurately: owned groups exclude matching `<lang>.lproj/<leaf>` (including
    //     suppressing ODR tags on the excluded file), while inverse groups include all matching
    //     `<lang>.lproj/<leaf>` entries into the non-owning target (and still surface ODR tags).
    let dir_loc_owned = td.path().join("SyncLocOwnedExcl");
    write_sync_project(
        &dir_loc_owned,
        "",
        r#"membershipExceptions = ( "/Localized/Banner.json", ); assetTagsByRelativePath = { "/Localized: Banner.json" = (excluded_loc_tag,); };"#,
        "",
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &dir_loc_owned,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "owned sync group excluding /Localized/Banner.json must exclude en.lproj/Banner.json and not false-positive on its ODR tag"
    );
    let plan_loc_owned = crate::pbxproj_build::PbxProject::parse_xcodeproj(
        &dir_loc_owned.join("SyncOdr.xcodeproj"),
        "Debug",
    )
    .unwrap();
    let demo_owned = plan_loc_owned
        .targets
        .iter()
        .find(|t| t.name == "DemoApp")
        .unwrap();
    assert!(
        !demo_owned.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::LocalizedFile { path, .. }
                if path.file_name().and_then(|s| s.to_str()) == Some("Banner.json")
        )),
        "owned sync group with /Localized/Banner.json in membershipExceptions must omit Banner.json: {:?}",
        demo_owned.resources
    );

    let dir_loc_inv = td.path().join("SyncLocInverseIncl");
    write_sync_project(
        &dir_loc_inv,
        "",
        "",
        r#"membershipExceptions = ( "/Localized/Banner.json", );"#,
    );
    let plan_loc_inv = crate::pbxproj_build::PbxProject::parse_xcodeproj(
        &dir_loc_inv.join("SyncOdr.xcodeproj"),
        "Debug",
    )
    .unwrap();
    let sibling_inv = plan_loc_inv
        .targets
        .iter()
        .find(|t| t.name == "SiblingApp")
        .unwrap();
    assert!(
        sibling_inv.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::LocalizedFile { lang, path }
                if lang == "en" && path.file_name().and_then(|s| s.to_str()) == Some("Banner.json")
        )),
        "inverse sync exception with /Localized/Banner.json must include en.lproj/Banner.json: {:?}",
        sibling_inv.resources
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &dir_loc_inv,
            None,
            "SiblingApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "inverse /Localized/Banner.json without ODR tags must stay Eligible"
    );

    let dir_loc_inv_odr = td.path().join("SyncLocInverseOdr");
    write_sync_project(
        &dir_loc_inv_odr,
        "",
        "",
        r#"membershipExceptions = ( "/Localized/Banner.json", ); assetTagsByRelativePath = { "/Localized/Banner.json" = (inv_loc_pack,); };"#,
    );
    let res_inv_odr = preflight_direct_macos_eligibility(
        &dir_loc_inv_odr,
        None,
        "SiblingApp",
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
            res_inv_odr,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("[on-demand-resources]")
                    && reason.contains("Banner.json")
                    && reason.contains("inv_loc_pack")
        ),
        "inverse /Localized/Banner.json with ODR tag must fail closed, got {res_inv_odr:?}"
    );

    // (g2) Ordinary `Localized/` and `Features/Localized/` directories (without a leading
    //      `/Localized/` synthetic reference-ID slash) stay plain relative paths: owned
    //      exclusions exclude `Localized/MacOnly.swift` without accidentally excluding
    //      `en.lproj/MacOnly.swift`, and inverse inclusions include
    //      `Features/Localized/Shared.swift` into the non-owning target.
    let dir_plain_loc = td.path().join("SyncPlainLocalizedDirs");
    write_sync_project(
        &dir_plain_loc,
        "",
        r#"membershipExceptions = ( "Localized/MacOnly.swift", );"#,
        r#"membershipExceptions = ( "Features/Localized/Shared.swift", );"#,
    );
    fs::create_dir_all(dir_plain_loc.join("AppSync/Localized")).unwrap();
    fs::create_dir_all(dir_plain_loc.join("AppSync/Features/Localized")).unwrap();
    fs::write(
        dir_plain_loc.join("AppSync/Localized/MacOnly.swift"),
        "struct MacOnly {}\n",
    )
    .unwrap();
    fs::write(
        dir_plain_loc.join("AppSync/en.lproj/MacOnly.swift"),
        "// localized fixture\n",
    )
    .unwrap();
    fs::write(
        dir_plain_loc.join("AppSync/Features/Localized/Shared.swift"),
        "struct SharedLocalizedHelper {}\n",
    )
    .unwrap();
    let plan_plain_loc = crate::pbxproj_build::PbxProject::parse_xcodeproj(
        &dir_plain_loc.join("SyncOdr.xcodeproj"),
        "Debug",
    )
    .unwrap();
    let demo_plain = plan_plain_loc
        .targets
        .iter()
        .find(|t| t.name == "DemoApp")
        .unwrap();
    assert!(
        !demo_plain
            .sources
            .iter()
            .any(|s| s.path.ends_with("Localized/MacOnly.swift")),
        "owned sync group excluding Localized/MacOnly.swift must exclude that file: {:?}",
        demo_plain.sources
    );
    assert!(
        demo_plain.resources.iter().any(|r| matches!(
            r,
            crate::pbxproj_build::PbxResourceItem::LocalizedFile { lang, path }
                if lang == "en" && path.file_name().and_then(|s| s.to_str()) == Some("MacOnly.swift")
        )),
        "excluding plain Localized/MacOnly.swift must not exclude en.lproj/MacOnly.swift: {:?}",
        demo_plain.resources
    );
    let sibling_plain = plan_plain_loc
        .targets
        .iter()
        .find(|t| t.name == "SiblingApp")
        .unwrap();
    assert!(
        sibling_plain
            .sources
            .iter()
            .any(|s| s.path.ends_with("Features/Localized/Shared.swift")),
        "inverse sync group including Features/Localized/Shared.swift must include it: {:?}",
        sibling_plain.sources
    );

    // (h) Unmodeled `PBXFileSystemSynchronizedBuildFileExceptionSet` fields
    //     (`platformFiltersByRelativePath`, `attributesByRelativePath`, and unrecognized
    //     reference-ID `membershipExceptions`) fail closed with `[synchronized-group-exception]`
    //     when targeting the active target (even with `ENABLE_ON_DEMAND_RESOURCES = NO`), while an
    //     unrelated sibling target does not block `DemoApp`.
    for (label, exc_body, expected_needle) in [
        (
            "platform_filters",
            r#"platformFiltersByRelativePath = { "Levels/level1.json" = (ios,); };"#,
            "platformFiltersByRelativePath",
        ),
        (
            "attributes_by_rel",
            r#"attributesByRelativePath = { "Levels/level1.json" = (Weak,); };"#,
            "attributesByRelativePath",
        ),
        (
            "unknown_ref_id_membership_exc",
            r#"membershipExceptions = ( "/UnknownRef: Banner.json", );"#,
            "unrecognized reference-ID membershipExceptions",
        ),
    ] {
        let active_dir = td.path().join(format!("SyncExcActive_{label}"));
        write_sync_project(
            &active_dir,
            "ENABLE_ON_DEMAND_RESOURCES = NO;",
            exc_body,
            "",
        );
        let res_active = preflight_direct_macos_eligibility(
            &active_dir,
            None,
            "DemoApp",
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
                res_active,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("[synchronized-group-exception]")
                        && reason.contains(expected_needle)
            ),
            "{label} on active DemoApp must fail closed with [synchronized-group-exception], got {res_active:?}"
        );

        let sib_dir = td.path().join(format!("SyncExcSibling_{label}"));
        write_sync_project(&sib_dir, "", "", exc_body);
        assert_eq!(
            preflight_direct_macos_eligibility(
                &sib_dir,
                None,
                "DemoApp",
                ApplePlatform::IosSimulator,
                "Debug",
                "build",
                false,
                false,
                false,
                &[],
            ),
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            },
            "{label} on unrelated SiblingApp must not block DemoApp"
        );
    }
}

#[test]
fn clang_enable_modules_invalid_values_fail_closed_in_preflight_and_direct_compile() {
    let td = tempfile::tempdir().unwrap();

    for bad in ["MAYBE", "2", "$(FOO)"] {
        let dir = td.path().join(format!(
            "BadClangModules_{}",
            bad.replace(['$', '(', ')'], "_")
        ));
        write_minimal_ios_app_xcodeproj(
            &dir,
            &format!(r#"CLANG_ENABLE_MODULES = "{bad}";"#),
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        );
        let pre = preflight_direct_macos_eligibility(
            &dir,
            None,
            "DemoApp",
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
                pre,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("CLANG_ENABLE_MODULES") && reason.contains(bad)
            ),
            "invalid CLANG_ENABLE_MODULES={bad:?} must return Fallback in preflight, got {pre:?}"
        );

        #[cfg(target_os = "macos")]
        {
            let mut opts = MacosDirectBuildOptions::new(&dir, dir.join("work"), dir.join("cache"));
            opts.scheme_or_target = Some("DemoApp".to_string());
            opts.platform = ApplePlatform::IosSimulator;
            let err = build_macos_direct(&opts).unwrap_err();
            let err_msg = format!("{err:#}");
            assert!(
                err_msg.contains("[unmodeled-setting]")
                    && err_msg.contains("CLANG_ENABLE_MODULES")
                    && err_msg.contains(bad),
                "invalid CLANG_ENABLE_MODULES={bad:?} must fail closed in build_macos_direct, got: {err_msg}"
            );
        }
    }

    for valid in ["YES", "NO"] {
        let dir = td.path().join(format!("ValidClangModules_{valid}"));
        write_minimal_ios_app_xcodeproj(
            &dir,
            &format!("CLANG_ENABLE_MODULES = {valid};"),
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        );
        assert_eq!(
            preflight_direct_macos_eligibility(
                &dir,
                None,
                "DemoApp",
                ApplePlatform::IosSimulator,
                "Debug",
                "build",
                false,
                false,
                false,
                &[],
            ),
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            }
        );
    }
}

#[test]
fn cached_pbx_plan_is_not_poisoned_by_ambient_source_filter_env_and_untrusted_pr_never_probes_env()
{
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("SourceFilterCache");
    let cache_dir = td.path().join("pbx-cache");
    fs::create_dir_all(dir.join("Sub")).unwrap();
    fs::write(dir.join("Sub/Bad.swift"), "let broken: Int = \"nope\"\n").unwrap();
    fs::write(dir.join("Sub/level1.json"), r#"{"level":1}"#).unwrap();

    // `Sub/level1.json` carries `ASSET_TAGS = (level1,)`, which triggers an `on-demand-resources`
    // fallback UNLESS `EXCLUDED_SOURCE_FILE_NAMES` drops it during planning. If Run 1 (with
    // ambient env set) poisoned the cached `PbxProject` by skipping source filtering, Run 2 (with
    // env unset) would spuriously fail preflight on `on-demand-resources` and retain `Sub/Bad.swift`.
    let xp = write_minimal_ios_app_xcodeproj(
        &dir,
        r#""EXCLUDED_SOURCE_FILE_NAMES[arch=*]" = "Sub/Bad.swift Sub/level1.json";
				"INCLUDED_SOURCE_FILE_NAMES[arch=*]" = "$(M3_SOURCE_FILTER_CUSTOM_VIDEO)";"#,
        r#"AA000010 = { isa = PBXBuildFile; fileRef = BB000010; };
		BB000010 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sub/Bad.swift; sourceTree = "<group>"; };
		AA000011 = { isa = PBXBuildFile; fileRef = BB000011; settings = { ASSET_TAGS = (level1, ); }; };
		BB000011 = { isa = PBXFileReference; lastKnownFileType = text.json; path = Sub/level1.json; sourceTree = "<group>"; };"#,
        "AA000010,",
        "AA000011,",
        "BB000010, BB000011,",
        "",
        "",
        "",
    );

    let empty_overrides = BTreeMap::new();
    let run_preflight = |untrusted_pr: bool| {
        preflight_direct_macos_eligibility_with_cache(
            &dir,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            untrusted_pr,
            false,
            false,
            &[],
            None,
            None,
            Some(&cache_dir),
            &empty_overrides,
        )
    };

    // Run 1: ambient env var set -> preflight must fail closed while populating the pure v17 cache.
    {
        let mut env = xcloom_test_support::EnvGuard::new();
        env.set("M3_SOURCE_FILTER_CUSTOM_VIDEO", "Sub/Bad.swift");
        let pre1 = run_preflight(false);
        assert!(
            matches!(
                pre1,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("M3_SOURCE_FILTER_CUSTOM_VIDEO")
            ),
            "Run 1 with ambient env set must fall back, got {pre1:?}"
        );
    }

    // Run 2: ambient env var unset, reusing the exact same `cache_dir` -> must hit the clean v17
    // cached plan, pass preflight (Eligible), and have `Sub/Bad.swift` & `Sub/level1.json` dropped.
    {
        let mut env = xcloom_test_support::EnvGuard::new();
        env.remove("M3_SOURCE_FILTER_CUSTOM_VIDEO");
        let pre2 = run_preflight(false);
        assert_eq!(
            pre2,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            },
            "Run 2 after unsetting ambient env must not see a poisoned cached plan"
        );

        let stat_cache = StatHashCache::load(&cache_dir);
        let proj = load_or_parse_xcodeproj_cached_confined(
            &xp,
            "Debug",
            ApplePlatform::IosSimulator,
            "",
            &BTreeMap::new(),
            &cache_dir,
            &stat_cache,
            None,
        )
        .unwrap();
        let app = proj.targets.iter().find(|t| t.name == "DemoApp").unwrap();
        assert!(
            !app.sources.iter().any(|s| s.path.ends_with("Bad.swift")),
            "cached plan must drop Sub/Bad.swift: {:?}",
            app.sources
        );
        assert!(
            app.resources.is_empty(),
            "cached plan must drop Sub/level1.json: {:?}",
            app.resources
        );

        // Run 3a: `--untrusted-pr` with env var UNSET must still fail closed.
        let untrusted_unset = run_preflight(true);
        assert!(
            matches!(
                untrusted_unset,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("M3_SOURCE_FILTER_CUSTOM_VIDEO")
            ),
            "untrusted_pr must fail closed on unset macro without probing env, got {untrusted_unset:?}"
        );

        // Run 3b: `--untrusted-pr` with env var SET must produce the EXACT same Fallback reason.
        env.set("M3_SOURCE_FILTER_CUSTOM_VIDEO", "Sub/Bad.swift");
        let untrusted_set = run_preflight(true);
        assert_eq!(
            untrusted_unset, untrusted_set,
            "untrusted_pr preflight output must be indistinguishable whether host env var is set or unset"
        );
    }
}

#[test]
fn untrusted_source_filter_never_short_circuits_other_unsupported_inputs() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("UntrustedNoShortCircuit");
    let xp = write_minimal_ios_app_xcodeproj(
        &dir,
        r#"EXCLUDED_SOURCE_FILE_NAMES = "$(ANY_UNSET_VAR)";"#,
        r#"SH000001 = { isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); inputPaths = (); name = "Run Script"; outputPaths = (); runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = "echo hi\n"; };"#,
        "",
        "",
        "",
        "",
        "",
        "",
    );
    let pbx_path = xp.join("project.pbxproj");
    let pbx_src = fs::read_to_string(&pbx_path).unwrap();
    let updated_pbx = pbx_src.replace(
        "buildPhases = ( DD000001, DD000002, DD000003, );",
        "buildPhases = ( DD000001, DD000002, DD000003, SH000001, );",
    );
    assert_ne!(pbx_src, updated_pbx, "must attach SH000001 to buildPhases");
    fs::write(&pbx_path, updated_pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj(&xp, "Debug").unwrap();
    let app = proj.select_application_target(Some("DemoApp")).unwrap();
    assert_eq!(app.shell_script_phases.len(), 1);
    let order = proj.topological_build_order(&app.id).unwrap();

    // `trusted_scripts = false`, `untrusted_source_build = true`: BOTH `unmodeled-setting`
    // (from strict no-env source filter) AND `run-script` MUST be returned — never short-circuited!
    let issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app,
        &order,
        false,
        ApplePlatform::IosSimulator,
        &crate::product_spec::live::ActiveXcodeSpecs::TestAssumeMatched,
        super::super::eligibility::EligibilityContext {
            untrusted_source_build: true,
            developer_dir: None,
        },
    );
    assert!(
        issues
            .iter()
            .any(|u| u.category == "unmodeled-setting" && u.item.contains("ANY_UNSET_VAR")),
        "expected unmodeled-setting for ANY_UNSET_VAR, got {issues:?}"
    );
    assert!(
        issues.iter().any(|u| u.category == "run-script"),
        "untrusted source filter must NOT short-circuit run-script reporting, got {issues:?}"
    );

    // Even when `allow_unsupported` allows `unmodeled-setting`, `enforce_supported_inputs`
    // MUST still reject the build because `run-script` was preserved.
    let allow_unmodeled: BTreeSet<String> = ["unmodeled-setting".to_string()].into_iter().collect();
    let err = crate::unsupported::enforce_supported_inputs(&issues, &allow_unmodeled)
        .expect_err("allowing unmodeled-setting must NOT bypass run-script");
    assert!(
        err.to_string().contains("run-script"),
        "expected run-script failure after allowing unmodeled-setting, got: {err:#}"
    );
}

#[test]
fn pbxproj_parse_and_preflight_fail_closed_on_default_modifier_over_builtin_env_and_wrapper() {
    let td = tempfile::tempdir().unwrap();

    // d1: `x_$(SWIFT_PLATFORM_TARGET_PREFIX:default=ios).swift` through full `parse_xcodeproj`
    // + `preflight_direct_macos_eligibility` must fail closed (NEVER expand `:default=ios` early).
    let dir_d1 = td.path().join("DefaultBuiltin");
    fs::create_dir_all(&dir_d1).unwrap();
    fs::write(dir_d1.join("x_ios.swift"), "let flavor = \"ios\"\n").unwrap();
    fs::write(dir_d1.join("x_macos.swift"), "let flavor = \"macos\"\n").unwrap();
    let xp_d1 = write_minimal_ios_app_xcodeproj(
        &dir_d1,
        r#"EXCLUDED_SOURCE_FILE_NAMES = "x_*.swift";
				INCLUDED_SOURCE_FILE_NAMES = "x_$(SWIFT_PLATFORM_TARGET_PREFIX:default=ios).swift";"#,
        r#"AA000010 = { isa = PBXBuildFile; fileRef = BB000010; };
		BB000010 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = x_ios.swift; sourceTree = "<group>"; };
		AA000011 = { isa = PBXBuildFile; fileRef = BB000011; };
		BB000011 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = x_macos.swift; sourceTree = "<group>"; };"#,
        "AA000010, AA000011,",
        "",
        "BB000010, BB000011,",
        "",
        "",
        "",
    );
    let proj_d1 = PbxProject::parse_xcodeproj(&xp_d1, "Debug").unwrap();
    let app_d1 = proj_d1.select_application_target(Some("DemoApp")).unwrap();
    assert!(
        app_d1.build_settings["INCLUDED_SOURCE_FILE_NAMES"]
            .contains("SWIFT_PLATFORM_TARGET_PREFIX"),
        "parse_xcodeproj must preserve undefined built-in :default=, got {:?}",
        app_d1.build_settings["INCLUDED_SOURCE_FILE_NAMES"]
    );
    let pre_d1 = preflight_direct_macos_eligibility(
        &dir_d1,
        None,
        "DemoApp",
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
            pre_d1,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("SWIFT_PLATFORM_TARGET_PREFIX")
        ),
        "d1 built-in :default= must fail closed in preflight, got {pre_d1:?}"
    );

    // d2: `x_$(REVIEW_ENV_PROBE_R2:default=ios).swift` through full `parse_xcodeproj` + preflight:
    // fails closed when set in ambient env or under `--untrusted-pr`, eligible when env is unset.
    let dir_d2 = td.path().join("DefaultEnv");
    fs::create_dir_all(&dir_d2).unwrap();
    fs::write(dir_d2.join("x_ios.swift"), "let flavor = \"ios\"\n").unwrap();
    fs::write(dir_d2.join("x_macos.swift"), "let flavor = \"macos\"\n").unwrap();
    write_minimal_ios_app_xcodeproj(
        &dir_d2,
        r#"EXCLUDED_SOURCE_FILE_NAMES = "x_*.swift";
				INCLUDED_SOURCE_FILE_NAMES = "x_$(REVIEW_ENV_PROBE_R2:default=ios).swift";"#,
        r#"AA000010 = { isa = PBXBuildFile; fileRef = BB000010; };
		BB000010 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = x_ios.swift; sourceTree = "<group>"; };
		AA000011 = { isa = PBXBuildFile; fileRef = BB000011; };
		BB000011 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = x_macos.swift; sourceTree = "<group>"; };"#,
        "AA000010, AA000011,",
        "",
        "BB000010, BB000011,",
        "",
        "",
        "",
    );
    {
        let mut env = xcloom_test_support::EnvGuard::new();
        env.set("REVIEW_ENV_PROBE_R2", "macos");
        let pre_d2_set = preflight_direct_macos_eligibility(
            &dir_d2,
            None,
            "DemoApp",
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
                pre_d2_set,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("REVIEW_ENV_PROBE_R2")
            ),
            "d2 env-defined :default= must fail closed in preflight, got {pre_d2_set:?}"
        );

        env.remove("REVIEW_ENV_PROBE_R2");
        let pre_d2_unset = preflight_direct_macos_eligibility(
            &dir_d2,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        assert_eq!(
            pre_d2_unset,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            },
            "d2 unset custom :default= must be Eligible when ambient env is unset"
        );

        let pre_d2_untrusted = preflight_direct_macos_eligibility(
            &dir_d2,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        );
        assert!(
            matches!(
                pre_d2_untrusted,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("REVIEW_ENV_PROBE_R2")
            ),
            "d2 under --untrusted-pr must fail closed without probing env, got {pre_d2_untrusted:?}"
        );
    }

    // Indirect inline wrapper (`A_WRAPPER = "$(CURRENT_ARCH:default=arm64)"`):
    // fails closed through full `parse_xcodeproj` + preflight.
    let dir_wrap = td.path().join("DefaultIndirectWrapper");
    fs::create_dir_all(&dir_wrap).unwrap();
    write_minimal_ios_app_xcodeproj(
        &dir_wrap,
        r#"A_WRAPPER = "$(CURRENT_ARCH:default=arm64)";
				EXCLUDED_SOURCE_FILE_NAMES = "prefix_$(A_WRAPPER).swift";"#,
        "",
        "",
        "",
        "",
        "",
        "",
        "",
    );
    let pre_wrap = preflight_direct_macos_eligibility(
        &dir_wrap,
        None,
        "DemoApp",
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
            pre_wrap,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("CURRENT_ARCH")
        ),
        "indirect wrapper :default= over CURRENT_ARCH must fail closed in preflight, got {pre_wrap:?}"
    );
}

#[test]
fn test_preflight_allow_run_scripts_false_never_probes_host_env_on_source_filter() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("UntrustedTestFilter");
    let xp = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(
        repo.join("Tests/DemoTests.swift"),
        "import XCTest\nfinal class DemoTests: XCTestCase { func testOk() {} }\n",
    )
    .unwrap();
    fs::write(
        xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F1 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/DemoTests.swift; sourceTree = "<group>"; };
		B1 = { isa = PBXBuildFile; fileRef = F1; };
		P1 = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = DemoTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };
		G1 = { isa = PBXGroup; children = (F1, P1); sourceTree = "<group>"; };
		S1 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B1,); runOnlyForDeploymentPostprocessing = 0; };
		T1 = { isa = PBXNativeTarget; buildConfigurationList = CL1; buildPhases = (S1,); buildRules = (); dependencies = (); name = DemoTests; productName = DemoTests; productReference = P1; productType = "com.apple.product-type.bundle.unit-test"; };
		PRJ = { isa = PBXProject; buildConfigurationList = CLP; compatibilityVersion = "Xcode 14.0"; mainGroup = G1; productRefGroup = G1; targets = (T1,); };
		CP = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		C1 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = DemoTests; PRODUCT_BUNDLE_IDENTIFIER = com.example.demotests; GENERATE_INFOPLIST_FILE = YES; EXCLUDED_SOURCE_FILE_NAMES = "$(SECRET_HOST_ENV)"; }; name = Debug; };
		CLP = { isa = XCConfigurationList; buildConfigurations = (CP,); defaultConfigurationName = Debug; };
		CL1 = { isa = XCConfigurationList; buildConfigurations = (C1,); defaultConfigurationName = Debug; };
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();

    let empty_ids = BTreeSet::new();
    let run_test_preflight = |allow_run_scripts: bool| {
        preflight_direct_macos_test_eligibility_with_specs(
            &repo,
            None,
            "DemoTests",
            ApplePlatform::IosSimulator,
            &[],
            allow_run_scripts,
            None,
            &[],
            &empty_ids,
            None,
            None,
        )
    };

    let mut env = xcloom_test_support::EnvGuard::new();
    env.remove("XCLOOM_UNTRUSTED_PR").remove("SECRET_HOST_ENV");

    let untrusted_unset = run_test_preflight(false);
    assert!(
        matches!(
            untrusted_unset,
            DirectAutoPreflight::Fallback { ref reason } if reason.contains("SECRET_HOST_ENV")
        ),
        "test preflight with allow_run_scripts=false must fail closed on unset macro without XCLOOM_UNTRUSTED_PR, got {untrusted_unset:?}"
    );

    // Non-vacuous control: trusted test preflight (`allow_run_scripts = true`) with env unset is Eligible.
    assert_eq!(
        run_test_preflight(true),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "trusted test preflight with unset custom macro must remain Eligible"
    );

    env.set("SECRET_HOST_ENV", "secret-value");
    let untrusted_set = run_test_preflight(false);
    assert_eq!(
        untrusted_unset, untrusted_set,
        "test preflight with allow_run_scripts=false must return the exact same Fallback whether SECRET_HOST_ENV is set or unset"
    );
}

#[test]
fn preflight_handles_native_xctestplan_and_fails_closed_on_unsupported_plan_features_and_macros() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("PlanPreflightRepo");
    let xp = repo.join("Demo.xcodeproj");
    let sdir = xp.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(
        repo.join("Tests/DemoTests.swift"),
        "import XCTest\nfinal class DemoTests: XCTestCase { func testOk() {} }\n",
    )
    .unwrap();
    fs::write(
        xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F1 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/DemoTests.swift; sourceTree = "<group>"; };
		B1 = { isa = PBXBuildFile; fileRef = F1; };
		P1 = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = DemoTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };
		G1 = { isa = PBXGroup; children = (F1, P1); sourceTree = "<group>"; };
		S1 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B1,); runOnlyForDeploymentPostprocessing = 0; };
		T1 = { isa = PBXNativeTarget; buildConfigurationList = CL1; buildPhases = (S1,); buildRules = (); dependencies = (); name = DemoTests; productName = DemoTests; productReference = P1; productType = "com.apple.product-type.bundle.unit-test"; };
		PRJ = { isa = PBXProject; buildConfigurationList = CLP; compatibilityVersion = "Xcode 14.0"; mainGroup = G1; productRefGroup = G1; targets = (T1,); };
		CP = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		C1 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = DemoTests; PRODUCT_BUNDLE_IDENTIFIER = com.example.demotests; GENERATE_INFOPLIST_FILE = YES; }; name = Debug; };
		CLP = { isa = XCConfigurationList; buildConfigurations = (CP,); defaultConfigurationName = Debug; };
		CL1 = { isa = XCConfigurationList; buildConfigurations = (C1,); defaultConfigurationName = Debug; };
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();

    let scheme_path = sdir.join("Demo.xcscheme");
    fs::write(
        &scheme_path,
        r#"<Scheme version="1.7">
  <TestAction buildConfiguration="Debug" shouldUseLaunchSchemeArgsEnv="YES">
    <TestPlans>
      <TestPlanReference reference="container:Demo.xctestplan" default="YES"/>
    </TestPlans>
  </TestAction>
</Scheme>"#,
    )
    .unwrap();

    let empty_ids = BTreeSet::new();
    let run_preflight = || {
        preflight_direct_macos_test_eligibility_with_specs(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
            &[],
            &empty_ids,
            None,
            None,
        )
    };

    // 1. Confined `.xctestplan` (NetNewsWire-iOS shape + skippedTests + safe macro env + args) -> Eligible.
    fs::write(
        repo.join("Demo.xctestplan"),
        r#"{
          "configurations": [{"id": "11111111-2222-3333-4444-555555555555", "name": "Default", "options": {}}],
          "defaultOptions": {
            "codeCoverage": false,
            "commandLineArgumentEntries": [{"argument": "-Flag val"}],
            "environmentVariableEntries": [
              {"key": "DATA_DIR", "value": "$(SOURCE_ROOT)/$(PROJECT_NAME)_fixtures"},
              {"enabled": false, "key": "IGNORED_SECRET", "value": "$(HOST_ONLY_SECRET)"}
            ],
            "targetForVariableExpansion": {"containerPath": "container:Demo.xcodeproj", "identifier": "T1", "name": "DemoTests"}
          },
          "testTargets": [{
            "parallelizable": true,
            "skippedTests": ["SlowTests", "DemoTests/testFlaky()"],
            "target": {"containerPath": "container:Demo.xcodeproj", "identifier": "T1", "name": "DemoTests"}
          }],
          "version": 1
        }"#,
    )
    .unwrap();
    assert_eq!(
        run_preflight(),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "confined valid .xctestplan with safe macros and skippedTests must be Eligible"
    );

    // 2. Unresolved host-env macro (`$(FXA_PASSWORD)`) fails closed even when set in ambient env.
    let mut env_guard = xcloom_test_support::EnvGuard::new();
    env_guard.set("FXA_PASSWORD", "never-leak-this");
    fs::write(
        repo.join("Demo.xctestplan"),
        r#"{
          "configurations": [{"id": "11111111-2222-3333-4444-555555555555", "name": "Default", "options": {}}],
          "defaultOptions": {
            "environmentVariableEntries": [{"key": "FXA_PASS", "value": "$(FXA_PASSWORD)"}]
          },
          "testTargets": [{"target": {"containerPath": "container:Demo.xcodeproj", "identifier": "T1", "name": "DemoTests"}}],
          "version": 1
        }"#,
    )
    .unwrap();
    let unres = run_preflight();
    assert!(
        matches!(unres, DirectAutoPreflight::Fallback { ref reason } if reason.contains("FXA_PASSWORD")),
        "unresolved macro in .xctestplan env must fail closed, got {unres:?}"
    );

    // 3. Non-xcodeproj SwiftPM target (`container:Modules/RSWeb`, NetNewsWire-CI shape) fails closed.
    fs::write(
        repo.join("Demo.xctestplan"),
        r#"{
          "configurations": [{"id": "11111111-2222-3333-4444-555555555555", "name": "Default", "options": {}}],
          "defaultOptions": {"codeCoverage": false},
          "testTargets": [
            {"target": {"containerPath": "container:Demo.xcodeproj", "identifier": "T1", "name": "DemoTests"}},
            {"target": {"containerPath": "container:Modules/RSWeb", "identifier": "RSWebTests", "name": "RSWebTests"}}
          ],
          "version": 1
        }"#,
    )
    .unwrap();
    let spm_target = run_preflight();
    assert!(
        matches!(spm_target, DirectAutoPreflight::Fallback { ref reason } if reason.contains("RSWebTests")),
        "non-xcodeproj SwiftPM target in .xctestplan must fail closed, got {spm_target:?}"
    );

    // 4. Wikipedia shape (`codeCoverage: true`, `language: "en"`, `region: "US"`) fails closed cleanly.
    fs::write(
        repo.join("Demo.xctestplan"),
        r#"{
          "configurations": [{"id": "11111111-2222-3333-4444-555555555555", "name": "Default", "options": {}}],
          "defaultOptions": {
            "codeCoverage": true,
            "language": "en",
            "region": "US"
          },
          "testTargets": [{"target": {"containerPath": "container:Demo.xcodeproj", "identifier": "T1", "name": "DemoTests"}}],
          "version": 1
        }"#,
    )
    .unwrap();
    let wiki_like = run_preflight();
    assert!(
        matches!(
            wiki_like,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("codeCoverage")
                    && reason.contains("language")
                    && reason.contains("region")
        ),
        "Wikipedia-like .xctestplan options must fail closed, got {wiki_like:?}"
    );

    // 5. Missing `.xctestplan` fails closed cleanly.
    fs::remove_file(repo.join("Demo.xctestplan")).unwrap();
    let missing = run_preflight();
    assert!(
        matches!(missing, DirectAutoPreflight::Fallback { ref reason } if reason.contains("does not exist")),
        "missing .xctestplan must fail closed, got {missing:?}"
    );
}

#[test]
fn preflight_evaluates_watchos_companion_and_transitive_watch_framework_targets() {
    let td = tempfile::tempdir().unwrap();
    let write_watch_project = |dir: &Path, watch_extra_settings: &str| {
        fs::create_dir_all(dir.join("Demo.xcodeproj")).unwrap();
        fs::write(
            dir.join("App.swift"),
            "@main struct DemoApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(
            dir.join("WatchApp.swift"),
            "@main struct WatchApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(
            dir.join("WatchShared.swift"),
            "public struct WatchSharedValue { public init() {} }\n",
        )
        .unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
    archiveVersion = 1;
    objectVersion = 56;
    objects = {{
        BF_APP = {{ isa = PBXBuildFile; fileRef = FR_APP; }};
        BF_WAPP = {{ isa = PBXBuildFile; fileRef = FR_WAPP; }};
        BF_WFW = {{ isa = PBXBuildFile; fileRef = FR_WFW; }};
        FR_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
        FR_WAPP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WatchApp.swift; sourceTree = "<group>"; }};
        FR_WFW = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WatchShared.swift; sourceTree = "<group>"; }};
        G_ROOT = {{ isa = PBXGroup; children = (FR_APP, FR_WAPP, FR_WFW); sourceTree = "<group>"; }};
        PH_APP = {{ isa = PBXSourcesBuildPhase; files = (BF_APP); }};
        PH_WAPP = {{ isa = PBXSourcesBuildPhase; files = (BF_WAPP); }};
        PH_WFW = {{ isa = PBXSourcesBuildPhase; files = (BF_WFW); }};
        PROXY_WAPP = {{ isa = PBXContainerItemProxy; containerPortal = P_ROOT; proxyType = 1; remoteGlobalIDString = T_WAPP; remoteInfo = WatchApp; }};
        DEP_WAPP = {{ isa = PBXTargetDependency; target = T_WAPP; targetProxy = PROXY_WAPP; }};
        PROXY_WFW = {{ isa = PBXContainerItemProxy; containerPortal = P_ROOT; proxyType = 1; remoteGlobalIDString = T_WFW; remoteInfo = "Shared-watchOS"; }};
        DEP_WFW = {{ isa = PBXTargetDependency; target = T_WFW; targetProxy = PROXY_WFW; }};
        T_APP = {{ isa = PBXNativeTarget; name = DemoApp; productName = DemoApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_APP; buildPhases = (PH_APP); dependencies = (DEP_WAPP); }};
        T_WAPP = {{ isa = PBXNativeTarget; name = WatchApp; productName = WatchApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_WAPP; buildPhases = (PH_WAPP); dependencies = (DEP_WFW); }};
        T_WFW = {{ isa = PBXNativeTarget; name = "Shared-watchOS"; productName = Shared; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_WFW; buildPhases = (PH_WFW); dependencies = (); }};
        CL_PROJ = {{ isa = XCConfigurationList; buildConfigurations = (C_PROJ); defaultConfigurationName = Debug; }};
        CL_APP = {{ isa = XCConfigurationList; buildConfigurations = (C_APP); defaultConfigurationName = Debug; }};
        CL_WAPP = {{ isa = XCConfigurationList; buildConfigurations = (C_WAPP); defaultConfigurationName = Debug; }};
        CL_WFW = {{ isa = XCConfigurationList; buildConfigurations = (C_WFW); defaultConfigurationName = Debug; }};
        C_PROJ = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ SWIFT_VERSION = 5.0; }}; }};
        C_APP = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = DemoApp; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; GENERATE_INFOPLIST_FILE = YES; }}; }};
        C_WAPP = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = WatchApp; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo.watchkitapp; SDKROOT = watchos; SUPPORTED_PLATFORMS = "watchos watchsimulator"; WATCHOS_DEPLOYMENT_TARGET = 10.0; GENERATE_INFOPLIST_FILE = YES; {watch_extra_settings} }}; }};
        C_WFW = {{ isa = XCBuildConfiguration; name = Debug; buildSettings = {{ PRODUCT_NAME = Shared; PRODUCT_MODULE_NAME = Shared; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo.shared; SDKROOT = watchos; SUPPORTED_PLATFORMS = "watchos watchsimulator"; WATCHOS_DEPLOYMENT_TARGET = 10.0; GENERATE_INFOPLIST_FILE = YES; }}; }};
        P_ROOT = {{ isa = PBXProject; buildConfigurationList = CL_PROJ; mainGroup = G_ROOT; targets = (T_APP, T_WAPP, T_WFW); }};
    }};
    rootObject = P_ROOT;
}}
"#
        );
        fs::write(dir.join("Demo.xcodeproj/project.pbxproj"), pbx).unwrap();
    };

    // 1. Valid `ASSETCATALOG_COMPILER_COMPLICATION_NAME = Complication` on the watchOS companion
    //    (plus transitive watchOS framework `Shared-watchOS`) stays Eligible under iOS preflight.
    let ok_repo = td.path().join("WatchValidComplication");
    write_watch_project(
        &ok_repo,
        "ASSETCATALOG_COMPILER_COMPLICATION_NAME = Complication;",
    );
    let proj =
        crate::pbxproj_build::PbxProject::parse_xcodeproj(&ok_repo.join("Demo.xcodeproj"), "Debug")
            .unwrap();
    let app_t = proj.targets.iter().find(|t| t.name == "DemoApp").unwrap();
    let (companions, owned) = crate::direct_macos::watch::collect_watchos_companion_targets(
        &proj,
        app_t,
        ApplePlatform::IosSimulator,
    );
    assert_eq!(
        companions
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["WatchApp"]
    );
    assert!(
        owned.contains("T_WAPP") && owned.contains("T_WFW"),
        "watchOS companion graph must include both WatchApp and transitive Shared-watchOS framework: {owned:?}"
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &ok_repo,
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // 2. Unresolved `ASSETCATALOG_COMPILER_COMPLICATION_NAME = $(UNRESOLVED_COMP)` on the watchOS
    //    companion must fail closed in preflight (`Fallback`), matching `build_macos_direct`
    //    instead of passing preflight and crashing later with `XCLOOM-LINUX-UNSUPPORTED`.
    let bad_repo = td.path().join("WatchInvalidComplication");
    write_watch_project(
        &bad_repo,
        "ASSETCATALOG_COMPILER_COMPLICATION_NAME = \"$(UNRESOLVED_COMP)\";",
    );
    let bad_res = preflight_direct_macos_eligibility(
        &bad_repo,
        None,
        "DemoApp",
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
            bad_res,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("ASSETCATALOG_COMPILER_COMPLICATION_NAME")
                    && reason.contains("UNRESOLVED_COMP")
        ),
        "invalid watchOS companion setting must fail closed in preflight, got {bad_res:?}"
    );
}
