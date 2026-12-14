use super::{
    classify_copy_files_destination, copy_files_destination_is_standard as std_dst,
    CopyFilesEmbedDestination,
};
use xcloom_core::config::ApplePlatform;

#[test]
fn embed_destinations_xcode_uses_are_standard_and_others_are_not() {
    let ios = ApplePlatform::IosSimulator;
    let mac = ApplePlatform::MacOs;
    assert!(std_dst("13", "", ios));
    assert!(std_dst("10", "", ios));
    assert!(std_dst("6", "", ios));
    assert!(std_dst("1", "Extensions", ios));
    assert!(std_dst("1", "Extensions/", ios));
    assert!(std_dst("1", " Extensions/ ", ios));
    assert_eq!(
        classify_copy_files_destination("1", "Extensions", ios),
        Some(CopyFilesEmbedDestination::Extensions)
    );
    assert_eq!(
        classify_copy_files_destination("1", "Extensions/", ios),
        Some(CopyFilesEmbedDestination::Extensions)
    );
    assert!(std_dst("1", "Extensions", ApplePlatform::Ios));
    assert!(std_dst("1", "Extensions", ApplePlatform::WatchOs));
    assert!(std_dst("1", "Extensions", ApplePlatform::TvOs));
    assert!(std_dst("1", "Extensions", ApplePlatform::VisionOs));
    // On macOS, Wrapper (spec=1) writes to <App>.app/Extensions (bundle root, not Contents/),
    // so spec=1 Extensions MUST be rejected while spec=16 $(EXTENSIONS_FOLDER_PATH) is allowed.
    assert!(!std_dst("1", "Extensions", mac));
    assert!(!std_dst("1", "Extensions/", mac));
    assert_eq!(
        classify_copy_files_destination("16", "$(EXTENSIONS_FOLDER_PATH)", mac),
        Some(CopyFilesEmbedDestination::Extensions)
    );
    assert_eq!(
        classify_copy_files_destination("16", "$(CONTENTS_FOLDER_PATH)/Extensions", mac),
        Some(CopyFilesEmbedDestination::Extensions)
    );

    assert!(std_dst("16", "$(CONTENTS_FOLDER_PATH)/AppClips", ios));
    assert!(std_dst("16", "$(CONTENTS_FOLDER_PATH)/Watch/", ios));
    assert!(std_dst("16", "$(EXTENSIONS_FOLDER_PATH)", ios));
    assert!(std_dst("16", "$(CONTENTS_FOLDER_PATH)/Extensions", ios));

    assert!(!std_dst("1", "../Extensions", ios));
    assert!(!std_dst("1", "/Extensions", ios));
    assert!(!std_dst("1", "/Extensions/", ios));
    assert!(!std_dst("1", "./Extensions", ios));
    assert!(!std_dst("1", "Extensions/..", ios));
    assert!(!std_dst("1", "Extensions/../Extensions", ios));
    assert!(!std_dst("1", "Extensions//", ios));
    assert!(!std_dst("1", "Extensions/Sub", ios));
    assert!(!std_dst("1", "ArbitraryDir", ios));
    assert!(!std_dst("1", "", ios));
    assert!(!std_dst("1", "Contents/Library/LoginItems", ios));
    assert!(!std_dst("1", "Contents/Extensions", ios));
    assert!(!std_dst("1", "PlugIns", ios));
    assert!(!std_dst("1", "Extensions\\Sub", ios));
    assert!(!std_dst("1", "Extensions\0", ios));
    assert!(!std_dst("13", "/", ios));
    assert!(!std_dst("13", "Helpers", ios));
    assert!(!std_dst("7", "Fonts", ios));
    assert!(!std_dst("16", "Contents/Helpers", ios));
    assert!(!std_dst("", "", ios));
}

#[test]
fn object_version_77_dst_subfolder_names_map_canonically_and_fail_closed_on_unknown_or_conflict() {
    use crate::pbxproj_build::parse_openstep_pbxproj_ref;

    let expected = [
        ("None", "0"),
        ("Wrapper", "1"),
        ("InfoPlist", "2"),
        ("PkgInfo", "3"),
        ("MainExecutable", "4"),
        ("Contents", "5"),
        ("Executables", "6"),
        ("Resources", "7"),
        ("Headers", "8"),
        ("PrivateHeaders", "9"),
        ("Frameworks", "10"),
        ("SharedFrameworks", "11"),
        ("SharedSupport", "12"),
        ("PlugIns", "13"),
        ("AppleScripts", "14"),
        ("Java", "15"),
        ("Product", "16"),
        ("MainExecutable_Shallow", "17"),
    ];
    for (name, spec) in expected {
        assert_eq!(
            CopyFilesEmbedDestination::dst_subfolder_name_to_spec(name),
            Some(spec),
            "{name} must map to {spec}"
        );
    }
    for unknown in [
        "",
        "Absolute",
        "ProductsDirectory",
        "JavaResources",
        "XPCServices",
        "Bogus",
    ] {
        assert_eq!(
            CopyFilesEmbedDestination::dst_subfolder_name_to_spec(unknown),
            None,
            "unknown wrapper part {unknown:?} must fail closed"
        );
    }

    let resolve = |body: &str| {
        let raw = format!("{{ {body} }}");
        let val = parse_openstep_pbxproj_ref(&raw).unwrap();
        CopyFilesEmbedDestination::resolve_phase_dst_subfolder_spec(&val).map(str::to_string)
    };

    assert_eq!(resolve("dstSubfolder = PlugIns;"), Ok("13".into()));
    assert_eq!(resolve("dstSubfolder = Product;"), Ok("16".into()));
    assert_eq!(resolve("dstSubfolder = Frameworks;"), Ok("10".into()));
    assert_eq!(resolve("dstSubfolderSpec = 13;"), Ok("13".into()));
    assert_eq!(
        resolve("dstSubfolder = PlugIns; dstSubfolderSpec = 13;"),
        Ok("13".into())
    );

    let conflict = resolve("dstSubfolder = Frameworks; dstSubfolderSpec = 13;").unwrap_err();
    assert!(conflict.contains("conflicting"), "{conflict}");

    let unknown = resolve("dstSubfolder = Bogus;").unwrap_err();
    assert!(
        unknown.contains("unknown dstSubfolder='Bogus'"),
        "{unknown}"
    );

    let empty_sub = resolve("dstSubfolder = \"\";").unwrap_err();
    assert!(empty_sub.contains("unknown dstSubfolder=''"), "{empty_sub}");

    let missing = resolve("dstPath = \"\";").unwrap_err();
    assert_eq!(missing, "dstSubfolderSpec=");
}

#[test]
fn xcframework_only_copy_files_phase_fails_closed_on_unknown_or_conflicting_dst_subfolder() {
    let parse_with_phase_attrs = |phase_attrs: &str| {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let xp = root.join("Demo.xcodeproj");
        std::fs::create_dir_all(&xp).unwrap();
        std::fs::create_dir_all(root.join("Vendor.xcframework")).unwrap();
        std::fs::write(root.join("App.swift"), "struct App {}\n").unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {{
		ROOT = {{ isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); }};
		GRP = {{ isa = PBXGroup; children = ( F_APP, F_XCF ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		F_XCF = {{ isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor.xcframework; sourceTree = "<group>"; }};
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_XCF = {{ isa = PBXBuildFile; fileRef = F_XCF; }};
		PH_SRC = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP ); }};
		PH_COPY = {{ isa = PBXCopyFilesBuildPhase; dstPath = ""; {phase_attrs} files = ( BF_XCF ); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC, PH_COPY );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = Demo; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
        );
        std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();
        crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
            &xp,
            "Debug",
            xcloom_core::config::ApplePlatform::IosSimulator,
            Some("27.0"),
        )
        .unwrap()
    };

    let ok_proj = parse_with_phase_attrs("dstSubfolder = Frameworks;");
    assert!(
        !ok_proj
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "copy-files"),
        "valid dstSubfolder=Frameworks on xcframework phase must pass: {:?}",
        ok_proj.unsupported_inputs
    );

    let unknown_proj = parse_with_phase_attrs("dstSubfolder = MadeUp;");
    assert!(
            unknown_proj
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "copy-files"
                    && u.item.contains("unknown dstSubfolder='MadeUp'")),
            "unknown dstSubfolder on xcframework-only phase must fail closed: {:?}",
            unknown_proj.unsupported_inputs
        );

    let conflict_proj = parse_with_phase_attrs("dstSubfolder = PlugIns; dstSubfolderSpec = 10;");
    assert!(
            conflict_proj
                .unsupported_inputs
                .iter()
                .any(|u| u.category == "copy-files" && u.item.contains("conflicting")),
            "conflicting dstSubfolder + dstSubfolderSpec on xcframework-only phase must fail closed: {:?}",
            conflict_proj.unsupported_inputs
        );
}

#[test]
fn sources_phase_handles_declared_swift_and_fails_closed_on_undeclared_or_objc_built_products_refs()
{
    let parse_case = |fref_line: &str,
                      script_phase: &str,
                      phase_list: &str,
                      xcf_body: Option<&str>| {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let xp = repo.join("Demo.xcodeproj");
        std::fs::create_dir_all(&xp).unwrap();
        std::fs::write(repo.join("App.swift"), "import Foundation\n").unwrap();
        if let Some(body) = xcf_body {
            std::fs::write(repo.join("Out.xcfilelist"), body).unwrap();
        }
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {{
		ROOT = {{ isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); }};
		GRP = {{ isa = PBXGroup; children = ( F_APP, F_GEN ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		{fref_line}
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_GEN = {{ isa = PBXBuildFile; fileRef = F_GEN; }};
		{script_phase}
		PH_SRC = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP, BF_GEN ); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( {phase_list} );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = Demo; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
        );
        std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();
        crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
            &xp,
            "Debug",
            xcloom_core::config::ApplePlatform::IosSimulator,
            Some("27.0"),
        )
        .unwrap()
    };

    // 1. Script-declared generated Swift file via outputPaths -> allowed cleanly.
    let declared_swift = parse_case(
        r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = Secrets.swift; path = "../Secrets/Secrets.swift"; sourceTree = BUILT_PRODUCTS_DIR; };"#,
        r#"PH_GEN = { isa = PBXShellScriptBuildPhase; name = "Gen"; shellPath = /bin/sh; shellScript = "echo ok"; outputPaths = ( "$(BUILD_DIR)/Secrets/Secrets.swift" ); };"#,
        "PH_GEN, PH_SRC",
        None,
    );
    assert_eq!(declared_swift.targets[0].sources.len(), 1);
    assert!(
        !declared_swift
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "unsupported-source"),
        "declared PreCompile Swift output must not trigger generated-source fallback: {:?}",
        declared_swift.unsupported_inputs
    );

    // 2. Script-declared generated Swift file via outputFileListPaths (.xcfilelist) -> allowed.
    let declared_xcfilelist = parse_case(
        r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = Gen.swift; path = "Gen.swift"; sourceTree = DERIVED_FILE_DIR; };"#,
        r#"PH_GEN = { isa = PBXShellScriptBuildPhase; name = "Gen"; shellPath = /bin/sh; shellScript = "echo ok"; outputFileListPaths = ( "$(SRCROOT)/Out.xcfilelist" ); };"#,
        "PH_GEN, PH_SRC",
        Some("# outputs\n$(DERIVED_FILE_DIR)/Gen.swift\n"),
    );
    assert!(
        !declared_xcfilelist
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "unsupported-source"),
        "xcfilelist-declared PreCompile Swift output must pass: {:?}",
        declared_xcfilelist.unsupported_inputs
    );

    // 3. Undeclared BUILT_PRODUCTS_DIR .swift ref -> fails closed with generated-source!
    let undeclared_swift = parse_case(
        r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = Missing.swift; path = "../Secrets/Missing.swift"; sourceTree = BUILT_PRODUCTS_DIR; };"#,
        "",
        "PH_SRC",
        None,
    );
    assert!(
        undeclared_swift
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "unsupported-source" && u.item.contains("Missing.swift")),
        "undeclared BUILT_PRODUCTS_DIR .swift ref must fail closed: {:?}",
        undeclared_swift.unsupported_inputs
    );

    // 4. Generated BUILT_PRODUCTS_DIR .m ref (even if declared in script) -> fails closed!
    let generated_objc = parse_case(
        r#"F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; name = Gen.m; path = "Gen.m"; sourceTree = BUILT_PRODUCTS_DIR; };"#,
        r#"PH_GEN = { isa = PBXShellScriptBuildPhase; name = "Gen"; shellPath = /bin/sh; shellScript = "echo ok"; outputPaths = ( "$(BUILT_PRODUCTS_DIR)/Gen.m" ); };"#,
        "PH_GEN, PH_SRC",
        None,
    );
    assert!(
        generated_objc
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "unsupported-source" && u.item.contains("Gen.m")),
        "generated BUILT_PRODUCTS_DIR .m ref must fail closed: {:?}",
        generated_objc.unsupported_inputs
    );
}

#[test]
fn shell_script_phase_parses_array_script_and_post_resources_before_frameworks_stage() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("App.swift"), "struct App {}\n").unwrap();
    let xp = root.join("ArrayScript.xcodeproj");
    std::fs::create_dir_all(&xp).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); };
		GRP = { isa = PBXGroup; children = ( F_APP ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		PH_RES = { isa = PBXResourcesBuildPhase; files = (); };
		PH_SH = {
			isa = PBXShellScriptBuildPhase;
			name = "Compress Localizations";
			outputPaths = ( "$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/Localizations.zlib" );
			shellPath = /bin/sh;
			shellScript = (
				"echo line1 > \"${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/Localizations.zlib\"",
				"echo line2 >> \"${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/Localizations.zlib\"",
				"",
			);
		};
		PH_FW = { isa = PBXFrameworksBuildPhase; files = (); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC, PH_RES, PH_SH, PH_FW );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; }; name = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
        &xp,
        "Debug",
        xcloom_core::config::ApplePlatform::IosSimulator,
        Some("27.2"),
    )
    .unwrap();
    let phases = &proj.targets[0].shell_script_phases;
    assert_eq!(phases.len(), 1);
    assert_eq!(phases[0].name, "Compress Localizations");
    assert_eq!(
        phases[0].shell_script,
        "echo line1 > \"${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/Localizations.zlib\"\n\
echo line2 >> \"${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/Localizations.zlib\"\n"
    );
    assert_eq!(
        phases[0].stage,
        crate::pbxproj_build::PbxScriptStage::PostLink,
        "bundle-resource script placed after PBXResourcesBuildPhase (before Frameworks) must run at PostLink"
    );
}

#[test]
fn post_resources_pre_frameworks_script_producing_link_inputs_stays_post_compile() {
    let parse_stage = |script_def: &str, phase_order: &str| {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        std::fs::write(root.join("App.swift"), "struct App {}\n").unwrap();
        let xp = root.join("ScriptOrder.xcodeproj");
        std::fs::create_dir_all(&xp).unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		ROOT = {{ isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); }};
		GRP = {{ isa = PBXGroup; children = ( F_APP ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		PH_SRC = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP ); }};
		PH_RES = {{ isa = PBXResourcesBuildPhase; files = (); }};
		{script_def}
		PH_FW = {{ isa = PBXFrameworksBuildPhase; files = (); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( {phase_order} );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = Demo; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
        );
        std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();
        let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
            &xp,
            "Debug",
            xcloom_core::config::ApplePlatform::IosSimulator,
            Some("27.2"),
        )
        .unwrap();
        proj.targets[0].shell_script_phases[0].stage
    };

    // 1. Pre-Frameworks script generating a static library stays at `PostCompile` (before link).
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "GenLib"; outputPaths = ( "$(DERIVED_FILE_DIR)/libgen.a" ); shellPath = /bin/sh; shellScript = "touch \"$SCRIPT_OUTPUT_FILE_0\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );

    // 2. Pre-Frameworks script with `outputFileListPaths` stays at `PostCompile`.
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "ListOut"; outputFileListPaths = ( "outputs.xcfilelist" ); shellPath = /bin/sh; shellScript = "echo ok"; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );

    // 3. Generic pre-Frameworks script with no bundle resource path stays at `PostCompile`.
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "PreLinkStep"; shellPath = /bin/sh; shellScript = "echo prelink"; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );

    // 4. Pre-Frameworks script with empty `outputPaths` that explicitly writes into
    //    `${UNLOCALIZED_RESOURCES_FOLDER_PATH}` moves to `PostLink`.
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "PackRes"; shellPath = /bin/sh; shellScript = "cp a \"${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/b\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );

    // 5. Script placed AFTER both `Resources` and `Frameworks` is always `PostLink`.
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "PostAll"; shellPath = /bin/sh; shellScript = "echo done"; };"#,
            "PH_SRC, PH_RES, PH_FW, PH_SH",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );

    // 6. Script between Resources and Frameworks writing `$(PRODUCT_NAME).app/...` (or
    //    `${PRODUCT_NAME}.appex/...` / `${PRODUCT_NAME}.framework/Resources/...` /
    //    `${PRODUCT_NAME}.${WRAPPER_EXTENSION}/...`) moves to `PostLink`.
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "StampApp"; shellPath = /bin/sh; shellScript = "echo ok > \"$(TARGET_BUILD_DIR)/$(PRODUCT_NAME).app/stamp.txt\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "OutApp"; outputPaths = ( "$(TARGET_BUILD_DIR)/$(PRODUCT_NAME).app/Localizations.zlib" ); shellPath = /bin/sh; shellScript = "touch \"$SCRIPT_OUTPUT_FILE_0\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "StampFwRes"; shellPath = /bin/sh; shellScript = "echo ok > \"${TARGET_BUILD_DIR}/${PRODUCT_NAME}.framework/Resources/stamp\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "StampExt"; shellPath = /bin/sh; shellScript = "echo ok > \"${TARGET_BUILD_DIR}/${PRODUCT_NAME}.appex/stamp\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "StampWrapper"; shellPath = /bin/sh; shellScript = "echo ok > \"${TARGET_BUILD_DIR}/${PRODUCT_NAME}.${WRAPPER_EXTENSION}/stamp\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostLink
    );

    // 7. Script between Resources and Frameworks referencing bare `$PRODUCT_NAME` (or non-bundle
    //    suffixes like `.apple.c` / `.app_gen.o`) for codegen MUST stay at `PostCompile`.
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "BareProductCodegen"; shellPath = /bin/sh; shellScript = "echo \"// $PRODUCT_NAME\" > \"$DERIVED_FILE_DIR/Generated.c\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "NonBundleProductOut"; outputPaths = ( "$(DERIVED_FILE_DIR)/$(PRODUCT_NAME).apple.c", "$(DERIVED_FILE_DIR)/$(PRODUCT_NAME).app_gen.o" ); shellPath = /bin/sh; shellScript = "touch \"$SCRIPT_OUTPUT_FILE_0\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );
    assert_eq!(
        parse_stage(
            r#"PH_SH = { isa = PBXShellScriptBuildPhase; name = "FwLinkInput"; outputPaths = ( "$(BUILT_PRODUCTS_DIR)/$(PRODUCT_NAME).framework" ); shellPath = /bin/sh; shellScript = "mkdir -p \"$SCRIPT_OUTPUT_FILE_0\""; };"#,
            "PH_SRC, PH_RES, PH_SH, PH_FW",
        ),
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );
}

#[test]
fn resources_phase_handles_sibling_bundle_products_and_flags_unembedded_or_unknown_build_outputs() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let xp = repo.join("Demo.xcodeproj");
    std::fs::create_dir_all(&xp).unwrap();
    std::fs::write(repo.join("App.swift"), "struct App {}\n").unwrap();
    std::fs::write(repo.join("Ext.swift"), "struct Ext {}\n").unwrap();
    std::fs::write(repo.join("Fw.swift"), "public struct Fw {}\n").unwrap();
    std::fs::write(repo.join("Real.txt"), "hello\n").unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP, T_EXT, T_RES, T_FW ); };
		GRP = { isa = PBXGroup; children = ( F_APP, F_EXT, F_FW, F_REAL, F_RES_PROD, F_FW_PROD, F_GEN_RES, F_OBJ_RES ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		F_EXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Ext.swift; sourceTree = "<group>"; };
		F_FW = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Fw.swift; sourceTree = "<group>"; };
		F_REAL = { isa = PBXFileReference; lastKnownFileType = text; path = Real.txt; sourceTree = "<group>"; };
		F_RES_PROD = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; path = Foo.bundle; sourceTree = BUILT_PRODUCTS_DIR; };
		F_FW_PROD = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = Helper.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		F_GEN_RES = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Generated.plist; sourceTree = BUILT_PRODUCTS_DIR; };
		F_OBJ_RES = { isa = PBXFileReference; lastKnownFileType = text; path = Scratch.dat; sourceTree = OBJECT_FILE_DIR; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_EXT = { isa = PBXBuildFile; fileRef = F_EXT; };
		BF_FW = { isa = PBXBuildFile; fileRef = F_FW; };
		BF_REAL = { isa = PBXBuildFile; fileRef = F_REAL; };
		BF_APP_RES_BUNDLE = { isa = PBXBuildFile; fileRef = F_RES_PROD; };
		BF_EXT_RES_BUNDLE = { isa = PBXBuildFile; fileRef = F_RES_PROD; };
		BF_EXT_FW_AS_RES = { isa = PBXBuildFile; fileRef = F_FW_PROD; };
		BF_EXT_GEN_RES = { isa = PBXBuildFile; fileRef = F_GEN_RES; };
		BF_EXT_OBJ_RES = { isa = PBXBuildFile; fileRef = F_OBJ_RES; };
		PH_APP_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		PH_APP_RES = { isa = PBXResourcesBuildPhase; files = ( BF_REAL, BF_APP_RES_BUNDLE ); };
		PH_EXT_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_EXT ); };
		PH_EXT_RES = { isa = PBXResourcesBuildPhase; files = ( BF_EXT_RES_BUNDLE, BF_EXT_FW_AS_RES, BF_EXT_GEN_RES, BF_EXT_OBJ_RES ); };
		PH_FW_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_FW ); };
		PH_RES_RES = { isa = PBXResourcesBuildPhase; files = ( BF_REAL ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_APP_SRC, PH_APP_RES );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_EXT;
			buildPhases = ( PH_EXT_SRC, PH_EXT_RES );
			dependencies = ();
			name = DemoExt;
			productName = DemoExt;
			productType = "com.apple.product-type.app-extension";
		};
		T_RES = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_RES;
			buildPhases = ( PH_RES_RES );
			dependencies = ();
			name = FooResources;
			productName = Foo;
			productReference = F_RES_PROD;
			productType = "com.apple.product-type.bundle";
		};
		T_FW = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_FW;
			buildPhases = ( PH_FW_SRC );
			dependencies = ();
			name = Helper;
			productName = Helper;
			productReference = F_FW_PROD;
			productType = "com.apple.product-type.framework";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }; name = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_EXT = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = DemoExt; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo.ext"; }; name = Debug; };
		CL_EXT = { isa = XCConfigurationList; buildConfigurations = ( CFG_EXT ); defaultConfigurationName = Debug; };
		CFG_RES = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Foo; PRODUCT_BUNDLE_IDENTIFIER = "com.example.foo"; }; name = Debug; };
		CL_RES = { isa = XCConfigurationList; buildConfigurations = ( CFG_RES ); defaultConfigurationName = Debug; };
		CFG_FW = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Helper; PRODUCT_BUNDLE_IDENTIFIER = "com.example.helper"; }; name = Debug; };
		CL_FW = { isa = XCConfigurationList; buildConfigurations = ( CFG_FW ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    std::fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
        &xp,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("27.0"),
    )
    .unwrap();

    // 1. App target records dependency on sibling resource bundle target without placing
    //    `<SRCROOT>/Foo.bundle` in `resources` or emitting any unsupported input.
    let app = proj.targets.iter().find(|t| t.name == "Demo").unwrap();
    assert!(
        app.dependency_target_ids.contains(&"T_RES".to_string()),
        "app must record dependency on sibling resource bundle target: {:?}",
        app.dependency_target_ids
    );
    assert_eq!(app.resources.len(), 1, "{:?}", app.resources);
    assert!(
        matches!(&app.resources[0], crate::pbxproj_build::PbxResourceItem::BundleFile(p) if p.ends_with("Real.txt")),
        "app resources must contain only Real.txt, got: {:?}",
        app.resources
    );
    assert!(
        !proj
            .unsupported_inputs
            .iter()
            .any(|u| u.target.as_deref() == Some("Demo")),
        "app embedding sibling com.apple.product-type.bundle must emit zero unsupported inputs: {:?}",
        proj.unsupported_inputs
    );

    // 2. Appex target referencing sibling bundle, sibling framework, and unknown build-output
    //    sourceTree files records dependencies, skips fake `<SRCROOT>/...` resources, and emits
    //    registered fallback inputs so `--engine auto` falls back cleanly.
    let ext = proj.targets.iter().find(|t| t.name == "DemoExt").unwrap();
    assert!(ext.dependency_target_ids.contains(&"T_RES".to_string()));
    assert!(ext.dependency_target_ids.contains(&"T_FW".to_string()));
    assert!(
        ext.resources.is_empty(),
        "build-output resource refs must never leak into target.resources: {:?}",
        ext.resources
    );
    let ext_issues: Vec<_> = proj
        .unsupported_inputs
        .iter()
        .filter(|u| u.target.as_deref() == Some("DemoExt"))
        .collect();
    assert_eq!(ext_issues.len(), 4, "ext issues: {ext_issues:?}");
    for needle in ["FooResources", "Helper", "Generated.plist", "Scratch.dat"] {
        let matched = ext_issues
            .iter()
            .find(|u| u.item.contains(needle))
            .unwrap_or_else(|| panic!("expected issue mentioning {needle:?}, got {ext_issues:?}"));
        assert_eq!(matched.category, "copy-files");
        crate::unsupported::structured_fallback_from_unsupported(matched, false)
            .expect("emitted unsupported category must be registered in UNSUPPORTED_CATEGORIES");
    }
}
