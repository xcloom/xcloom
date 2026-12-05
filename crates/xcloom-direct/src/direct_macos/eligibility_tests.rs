use super::*;
use std::collections::BTreeMap;

pub(crate) fn target(pairs: &[(&str, &str)]) -> ResolvedPbxTarget {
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
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    }
}

#[test]
fn only_unmodeled_non_default_settings_are_reported() {
    // Template warnings, modeled settings and defaults are fine.
    let ok = target(&[
        ("CLANG_WARN_COMMA", "YES"),
        ("GCC_WARN_UNUSED_VARIABLE", "YES"),
        ("ENABLE_STRICT_OBJC_MSGSEND", "YES"),
        ("GCC_NO_COMMON_BLOCKS", "YES"),
        (
            "LD_RUNPATH_SEARCH_PATHS",
            "$(inherited) @executable_path/Frameworks",
        ),
        ("SWIFT_UPCOMING_FEATURE_EXISTENTIAL_ANY", "YES"),
        ("SWIFT_OPTIMIZATION_LEVEL", "-Onone"),
    ]);
    assert!(
        unmodeled_settings(&ok).is_empty(),
        "{:?}",
        unmodeled_settings(&ok)
    );

    // A codegen setting the engine does not implement, set to a non-default value.
    let name = TOOL_OPTIONS
        .iter()
        .find(|(n, d, _)| setting_registry::lookup(n).is_none() && !d.contains("$(") && *d == "NO")
        .map(|(n, _, _)| *n)
        .expect("an unmodeled boolean option with default NO");
    let bad = target(&[(name, "YES")]);
    assert_eq!(
        unmodeled_settings(&bad),
        vec![(name.to_string(), "YES".to_string())]
    );
    // Setting it to its default is fine; `$(inherited)` alone is fine.
    assert!(unmodeled_settings(&target(&[(name, "NO")])).is_empty());
    assert!(unmodeled_settings(&target(&[(name, "$(inherited)")])).is_empty());
    let inputs = unmodeled_setting_inputs([&bad]);
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].category, "unmodeled-setting");
}

#[test]
fn settings_that_reach_an_option_through_its_default_are_reported() {
    // An option defaulting to $(ENABLE_LIBFUZZER) reports ENABLE_LIBFUZZER; the sanitizer
    // feeds both CLANG_ and SWIFT_ADDRESS_SANITIZER and is reported once.
    // (BUILD_LIBRARY_FOR_DISTRIBUTION, the default of SWIFT_ENABLE_LIBRARY_EVOLUTION, is modeled.)
    let t = target(&[
        ("ENABLE_LIBFUZZER", "YES"),
        ("ENABLE_ADDRESS_SANITIZER", "YES"),
    ]);
    let mut got = unmodeled_settings(&t);
    got.sort();
    assert_eq!(
        got,
        vec![
            ("ENABLE_ADDRESS_SANITIZER".to_string(), "YES".to_string()),
            ("ENABLE_LIBFUZZER".to_string(), "YES".to_string()),
        ]
    );
    // Defaults, settings the engine reads, and settings without effect on the product are fine.
    let ok = target(&[
        ("BUILD_LIBRARY_FOR_DISTRIBUTION", "NO"),
        ("LINK_WITH_STANDARD_LIBRARIES", "YES"),
        ("APPLICATION_EXTENSION_API_ONLY", "YES"),
        ("SWIFT_APPROACHABLE_CONCURRENCY", "YES"),
        ("DEBUG_INFORMATION_FORMAT", "dwarf-with-dsym"),
        ("COLOR_DIAGNOSTICS", "YES"),
        ("GCC_OPTIMIZATION_LEVEL", "0"),
        // CocoaPods sets it on every target.
        ("OTHER_LDFLAGS", "$(inherited) -ObjC -l\"Pods\""),
    ]);
    assert!(
        unmodeled_settings(&ok).is_empty(),
        "{:?}",
        unmodeled_settings(&ok)
    );
    assert_eq!(
        unmodeled_settings(&target(&[("LINK_WITH_STANDARD_LIBRARIES", "NO")])),
        vec![("LINK_WITH_STANDARD_LIBRARIES".to_string(), "NO".to_string())]
    );
}

#[test]
fn source_file_filters_and_excluded_build_arch_fall_back() {
    // Planning filters the files (SourceFileFilter); only an invalid pattern falls back.
    for (k, v) in [
        ("EXCLUDED_SOURCE_FILE_NAMES", "Mock*.swift"),
        ("INCLUDED_SOURCE_FILE_NAMES", "Real.swift"),
    ] {
        assert!(
            categories(&target(&[(k, v)]), ApplePlatform::IosSimulator).is_empty(),
            "{k}"
        );
    }
    assert_eq!(
        categories(
            &target(&[("EXCLUDED_SOURCE_FILE_NAMES", "Mock[.swift")]),
            ApplePlatform::IosSimulator
        ),
        vec!["unmodeled-setting: EXCLUDED_SOURCE_FILE_NAMES / INCLUDED_SOURCE_FILE_NAMES = Mock[.swift".to_string()]
    );
    // Only excluding the one architecture the engine builds falls back. A device build is
    // always arm64; `ARCHS` picks the architecture when set.
    type Row<'a> = (&'a [(&'a str, &'a str)], ApplePlatform, bool);
    let rows: [Row<'_>; 6] = [
        (&[("EXCLUDED_ARCHS", "arm64")], ApplePlatform::Ios, true),
        (
            &[("EXCLUDED_ARCHS", "i386 x86_64")],
            ApplePlatform::Ios,
            false,
        ),
        (
            &[("EXCLUDED_ARCHS", "i386")],
            ApplePlatform::IosSimulator,
            false,
        ),
        (&[("EXCLUDED_ARCHS", "arm64e")], ApplePlatform::Ios, false),
        (
            &[("EXCLUDED_ARCHS", "x86_64"), ("ARCHS", "x86_64")],
            ApplePlatform::MacOs,
            true,
        ),
        (
            &[("EXCLUDED_ARCHS", "x86_64"), ("ARCHS", "arm64")],
            ApplePlatform::MacOs,
            false,
        ),
    ];
    for (settings, platform, falls_back) in rows {
        let got: Vec<String> = categories(&target(settings), platform)
            .into_iter()
            .filter(|c| c.contains("EXCLUDED_ARCHS"))
            .collect();
        assert_eq!(
            !got.is_empty(),
            falls_back,
            "{settings:?} {platform:?}: {got:?}"
        );
    }
    // Entries are patterns, and an entry that does not resolve falls back.
    let arch = |v: &str| {
        let m: std::collections::BTreeMap<String, String> = [
            ("EXCLUDED_ARCHS".to_string(), v.to_string()),
            ("ARCHS_STANDARD".to_string(), "arm64 x86_64".to_string()),
        ]
        .into_iter()
        .collect();
        excluded_arch_issue(&m, "arm64").is_some()
    };
    for (v, hit) in [
        ("\"arm64\" i386", true),
        ("arm64e", false),
        ("arm64*", true),
        ("arm*", true),
        ("*", true),
        ("x86_64 i386", false),
        ("$(ARCHS_STANDARD)", true),
        ("$(SOME_UNKNOWN_ARCHS)", true),
        ("${NOPE}", true),
    ] {
        assert_eq!(arch(v), hit, "{v}");
    }
}

#[test]
fn compiler_and_linker_diagnostic_settings_never_fall_back() {
    let pairs: &[(&str, &str)] = &[
        ("CLANG_STATIC_ANALYZER_MODE", "deep"),
        ("CLANG_TIDY_BUGPRONE_MOVE_FORWARDING_REFERENCE", "NO"),
        ("CLANG_TIDY_BUGPRONE_REDUNDANT_BRANCH_CONDITION", "YES"),
        ("SWIFT_WARNINGS_AS_ERRORS_GROUPS", "DeprecatedDeclaration"),
        ("SWIFT_WARNINGS_AS_WARNINGS_GROUPS", "Unknown"),
        ("ENABLE_SECURITY_COMPILER_WARNINGS", "YES"),
        ("CLANG_MACRO_BACKTRACE_LIMIT", "5"),
        ("CLANG_MODULES_DISABLE_PRIVATE_WARNING", "YES"),
        (
            "CLANG_ALLOW_NON_MODULAR_INCLUDES_IN_FRAMEWORK_MODULES",
            "YES",
        ),
        ("LD_WARN_DUPLICATE_LIBRARIES", "YES"),
        ("LD_WARN_UNUSED_DYLIBS", "YES"),
        ("LINKER_DISPLAYS_MANGLED_NAMES", "YES"),
        ("diagnostic_message_length", "80"),
        ("print_note_include_stack", "NO"),
        ("GCC_TREAT_IMPLICIT_FUNCTION_DECLARATIONS_AS_ERRORS", "YES"),
        (
            "GCC_TREAT_INCOMPATIBLE_POINTER_TYPE_WARNINGS_AS_ERRORS",
            "YES",
        ),
    ];
    for (k, _) in pairs {
        assert_eq!(
            setting_registry::lookup(k),
            Some(setting_registry::Handling::NoProductEffect),
            "{k}"
        );
    }
    let t = target(pairs);
    assert!(
        unmodeled_settings(&t).is_empty(),
        "{:?}",
        unmodeled_settings(&t)
    );
}

fn categories(t: &ResolvedPbxTarget, p: ApplePlatform) -> Vec<String> {
    platform_inputs([t], p)
        .into_iter()
        .map(|u| format!("{}: {}", u.category, u.item))
        .collect()
}

#[test]
fn structural_shapes_the_engine_does_not_lay_out_fall_back() {
    use ApplePlatform::{Ios, IosSimulator, MacOs};
    let mut ext = target(&[]);
    ext.product_type = "com.apple.product-type.app-extension".into();
    assert!(categories(&ext, IosSimulator).is_empty());
    assert!(categories(&ext, MacOs)[0].starts_with("macos-bundle-layout"));
    let fw = target(&[]); // framework
    assert!(categories(&fw, MacOs)[0].starts_with("macos-bundle-layout"));
    assert!(categories(&fw, Ios).is_empty());

    let mut wk = target(&[]);
    wk.product_type = "com.apple.product-type.watchkit2-extension".into();
    assert!(categories(&wk, IosSimulator)[0].starts_with("watch-target"));
    let mut watch_bundle = target(&[("SDKROOT", "watchos")]);
    watch_bundle.product_type = "com.apple.product-type.bundle".into();
    assert!(categories(&watch_bundle, IosSimulator)[0].starts_with("watch-target"));
    let mut ios_bundle = target(&[("SDKROOT", "iphoneos")]);
    ios_bundle.product_type = "com.apple.product-type.bundle".into();
    assert!(categories(&ios_bundle, IosSimulator).is_empty());

    // Mergeable libraries make the whole build fall back, attributed to the app.
    let mergeable = target(&[("MERGEABLE_LIBRARY", "YES")]);
    let mut app = target(&[]);
    app.name = "App".into();
    app.product_type = "com.apple.product-type.application".into();
    let issues = merge_inputs(&app, &[&app, &mergeable]);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].category, "mergeable-library");
    assert_eq!(issues[0].target.as_deref(), Some("App"));
    // Copy Files items are assembled into the app only; on another target they fall back.
    let copy = crate::pbxproj_build::PbxCopyFile {
        src: "/P/Tool".into(),
        bundle_dir: "Contents/Resources".into(),
        code_sign_on_copy: false,
        remove_headers_on_copy: false,
    };
    let mut copying_app = app.clone();
    copying_app.copy_files.push(copy.clone());
    let mut copying_fw = target(&[]);
    copying_fw.id = "FW".into();
    copying_fw.name = "FW".into();
    copying_fw.copy_files.push(copy);
    assert!(copy_files_inputs(&[&copying_app], &[&copying_app]).is_empty());
    let issues = copy_files_inputs(&[&copying_app], &[&copying_app, &copying_fw]);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].category, "copy-files");
    assert_eq!(issues[0].target.as_deref(), Some("FW"));
    // A test bundle's host app is assembled by its own app build.
    assert!(copy_files_inputs(&[&copying_fw, &copying_app], &[&copying_app]).is_empty());
    let mut copying_tool = copying_app.clone();
    copying_tool.product_type = "com.apple.product-type.tool".into();
    assert_eq!(
        copy_files_inputs(&[&copying_tool], &[&copying_tool]).len(),
        1
    );

    let merging_app = target(&[("MERGED_BINARY_TYPE", "automatic")]);
    assert_eq!(merge_inputs(&merging_app, &[&merging_app]).len(), 1);
    assert!(merge_inputs(&app, &[&app]).is_empty());

    let mut clip = target(&[]);
    clip.product_type = "com.apple.product-type.application.on-demand-install-capable".into();
    assert!(categories(&clip, IosSimulator).is_empty());
    assert!(categories(&clip, Ios)[0].starts_with("app-clip-device"));
}

#[test]
fn product_settings_outside_the_tool_specs_are_checked_where_they_apply() {
    use ApplePlatform::{Ios, IosSimulator, MacOs};
    let mut app = target(&[
        ("ENABLE_APP_SANDBOX", "YES"),
        ("ENABLE_HARDENED_RUNTIME", "YES"),
        ("CODE_SIGN_INJECT_BASE_ENTITLEMENTS", "NO"),
    ]);
    app.product_type = "com.apple.product-type.application".into();
    assert!(
        categories(&app, IosSimulator).is_empty(),
        "macOS-only and device-only settings"
    );
    // Sandbox and hardened runtime are signed as Xcode signs them (entitlement_settings,
    // signing::target_sign_settings); only an unknown folder-access value falls back.
    let mac = categories(&app, MacOs);
    assert!(
        !mac.iter()
            .any(|c| c.contains("ENABLE_APP_SANDBOX") || c.contains("HARDENED")),
        "{mac:?}"
    );
    let mut bad_folder = target(&[("ENABLE_USER_SELECTED_FILES", "everything")]);
    bad_folder.product_type = "com.apple.product-type.application".into();
    assert!(categories(&bad_folder, MacOs)
        .iter()
        .any(|c| c.contains("ENABLE_USER_SELECTED_FILES = everything")));
    assert!(categories(&app, Ios)
        .iter()
        .any(|c| c.contains("CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO")));

    let mut models = target(&[
        ("INFOPLIST_PREPROCESS", "YES"),
        ("COREML_CODEGEN_LANGUAGE", "Objective-C"),
        ("INTENTS_CODEGEN_LANGUAGE", "Swift"),
        ("MTL_PREPROCESSOR_DEFINITIONS", "$(inherited) FOO=1"),
        ("MTL_FAST_MATH", "YES"),
        ("SWIFT_UPCOMING_FEATURE_EXISTENTIAL_ANY", "MIGRATE"),
    ]);
    models.product_type = "com.apple.product-type.application".into();
    // Codegen and Metal settings only matter for targets with those inputs.
    let before = categories(&models, IosSimulator);
    // INFOPLIST_PREPROCESS is preprocessed (infoplist_preprocess), not a fallback.
    assert!(!before.iter().any(|c| c.contains("INFOPLIST_PREPROCESS")));
    assert!(before
        .iter()
        .any(|c| c.contains("SWIFT_UPCOMING_FEATURE_EXISTENTIAL_ANY = MIGRATE")));
    assert!(!before
        .iter()
        .any(|c| c.contains("COREML") || c.contains("MTL_")));
    models.ml_models.push("M.mlmodel".into());
    models.intent_definitions.push("I.intentdefinition".into());
    models.metal_sources.push("S.metal".into());
    let after = categories(&models, IosSimulator);
    // Objective-C codegen and the Metal settings are modeled (extra_compilers::codegen_mode,
    // resources::metal_setting_args).
    assert!(
        !after
            .iter()
            .any(|c| c.contains("COREML") || c.contains("MTL_")),
        "{after:?}"
    );
    assert!(
        !after.iter().any(|c| c.contains("INTENTS_CODEGEN_LANGUAGE")),
        "Swift is modeled"
    );
    let mut bad = models.clone();
    bad.build_settings
        .insert("MTL_LANGUAGE_REVISION".into(), "Metal99".into());
    bad.build_settings
        .insert("INTENTS_CODEGEN_LANGUAGE".into(), "Kotlin".into());
    let bad_cats = categories(&bad, IosSimulator);
    for want in [
        "MTL_LANGUAGE_REVISION = Metal99",
        "INTENTS_CODEGEN_LANGUAGE = Kotlin",
    ] {
        assert!(
            bad_cats.iter().any(|c| c.contains(want)),
            "{want}: {bad_cats:?}"
        );
    }
}

fn write_extensionkit_copy_files_fixture(
    root: &std::path::Path,
    dep_product_type: &str,
    dep_product_file: &str,
    dep_file_type: &str,
    dst_subfolder_spec: &str,
    dst_path: &str,
) -> std::path::PathBuf {
    use std::fs;
    fs::create_dir_all(root.join("Sources")).unwrap();
    fs::create_dir_all(root.join("ExtSources")).unwrap();
    fs::write(
        root.join("Sources/App.swift"),
        "@main struct SampleCaptureApp { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        root.join("ExtSources/Capture.swift"),
        "public struct CaptureEntry {}\n",
    )
    .unwrap();
    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA01 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/App.swift"; sourceTree = "<group>"; }};
		AA02 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "ExtSources/Capture.swift"; sourceTree = "<group>"; }};
		BB01 = {{ isa = PBXBuildFile; fileRef = AA01; }};
		BB02 = {{ isa = PBXBuildFile; fileRef = AA02; }};
		BB03 = {{ isa = PBXBuildFile; fileRef = DD02; }};
		DD01 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SampleCapture.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		DD02 = {{ isa = PBXFileReference; explicitFileType = "{dep_file_type}"; includeInIndex = 0; path = "{dep_product_file}"; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE01 = {{ isa = PBXGroup; children = ( AA01, AA02, DD01, DD02, ); sourceTree = "<group>"; }};
		FF01 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB01, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF02 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB02, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF03 = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "{dst_path}";
			dstSubfolderSpec = {dst_subfolder_spec};
			files = ( BB03, );
			name = "Embed ExtensionKit Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		}};
		P001 = {{ isa = PBXContainerItemProxy; containerPortal = 4401; proxyType = 1; remoteGlobalIDString = 3302; remoteInfo = SampleCaptureExt; }};
		P002 = {{ isa = PBXTargetDependency; target = 3302; targetProxy = P001; }};
		1101 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				GENERATE_INFOPLIST_FILE = YES;
			}};
			name = Debug;
		}};
		1102 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = SampleCapture;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture";
				GENERATE_INFOPLIST_FILE = YES;
			}};
			name = Debug;
		}};
		1103 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = SampleCaptureExt;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture.capture";
				GENERATE_INFOPLIST_FILE = YES;
				SKIP_INSTALL = YES;
			}};
			name = Debug;
		}};
		2201 = {{ isa = XCConfigurationList; buildConfigurations = ( 1101, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		2202 = {{ isa = XCConfigurationList; buildConfigurations = ( 1102, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		2203 = {{ isa = XCConfigurationList; buildConfigurations = ( 1103, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		3301 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 2202;
			buildPhases = ( FF01, FF03, );
			buildRules = ();
			dependencies = ( P002, );
			name = SampleCapture;
			productName = SampleCapture;
			productReference = DD01;
			productType = "com.apple.product-type.application";
		}};
		3302 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 2203;
			buildPhases = ( FF02, );
			buildRules = ();
			dependencies = ();
			name = SampleCaptureExt;
			productName = SampleCaptureExt;
			productReference = DD02;
			productType = "{dep_product_type}";
		}};
		4401 = {{
			isa = PBXProject;
			buildConfigurationList = 2201;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = EE01;
			targets = ( 3301, 3302, );
		}};
	}};
	rootObject = 4401;
}}
"#
    );
    let proj_dir = root.join("SampleCapture.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
    proj_dir
}

#[test]
fn extensionkit_wrapper_copy_files_accepted_and_maps_to_extensions_subdir() {
    use crate::direct_macos::{
        preflight_direct_macos_eligibility, resolve_appex_embed_subdir_for_platform,
        DirectAutoPreflight,
    };
    use crate::pbxproj_build::{AppexEmbedSubdir, LinuxProjectKind, PbxProject};

    let td = tempfile::tempdir().unwrap();
    for (case, dep_ptype, dst_path) in [
        (
            "extkit_exact",
            "com.apple.product-type.extensionkit-extension",
            "Extensions",
        ),
        (
            "extkit_trailing_slash",
            "com.apple.product-type.extensionkit-extension",
            "Extensions/",
        ),
        (
            "appex_explicit_extensions",
            "com.apple.product-type.app-extension",
            "Extensions",
        ),
    ] {
        let repo = td.path().join(case);
        let proj_dir = write_extensionkit_copy_files_fixture(
            &repo,
            dep_ptype,
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            "1",
            dst_path,
        );
        let proj = PbxProject::parse_xcodeproj_for_platform(
            &proj_dir,
            "Debug",
            ApplePlatform::IosSimulator,
            None,
        )
        .unwrap();
        assert!(
            proj.unsupported_inputs.is_empty(),
            "{case}: unexpected unsupported_inputs: {:?}",
            proj.unsupported_inputs
        );
        let host = proj
            .targets
            .iter()
            .find(|t| t.name == "SampleCapture")
            .unwrap();
        assert_eq!(
            host.dep_embed_subdirs.get("3302"),
            Some(&AppexEmbedSubdir::Extensions),
            "{case}: host target must record explicit Extensions embed subdir"
        );
        assert_eq!(
            resolve_appex_embed_subdir_for_platform(
                host,
                "3302",
                dep_ptype,
                ApplePlatform::IosSimulator
            ),
            "Extensions",
            "{case}: destination must map to <App>.app/Extensions/<Name>.appex"
        );
        assert_eq!(
            preflight_direct_macos_eligibility(
                &repo,
                None,
                "SampleCapture",
                ApplePlatform::IosSimulator,
                "Debug",
                "build",
                false,
                false,
                false,
                &[],
            ),
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj
            },
            "{case}: direct-engine preflight must accept dstSubfolderSpec=1 dstPath='{dst_path}' without fallback"
        );
    }
}

#[test]
fn extensionkit_wrapper_copy_files_rejects_traversal_arbitrary_paths_and_non_appex() {
    use crate::direct_macos::{preflight_direct_macos_eligibility, DirectAutoPreflight};

    let td = tempfile::tempdir().unwrap();
    for (case, dep_ptype, dep_file, dep_ftype, dst_path) in [
        (
            "parent_traversal",
            "com.apple.product-type.extensionkit-extension",
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            "../Extensions",
        ),
        (
            "leading_slash",
            "com.apple.product-type.extensionkit-extension",
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            "/Extensions",
        ),
        (
            "arbitrary_dir",
            "com.apple.product-type.extensionkit-extension",
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            "ArbitraryDir",
        ),
        (
            "nested_subpath",
            "com.apple.product-type.extensionkit-extension",
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            "Extensions/Sub",
        ),
        (
            "empty_wrapper_root",
            "com.apple.product-type.extensionkit-extension",
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            "",
        ),
        (
            "non_appex_framework_to_extensions",
            "com.apple.product-type.framework",
            "SampleCaptureExt.framework",
            "wrapper.framework",
            "Extensions",
        ),
    ] {
        let repo = td.path().join(case);
        write_extensionkit_copy_files_fixture(&repo, dep_ptype, dep_file, dep_ftype, "1", dst_path);
        match preflight_direct_macos_eligibility(
            &repo,
            None,
            "SampleCapture",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ) {
            DirectAutoPreflight::Fallback { reason } => {
                assert!(
                    reason.contains("unsupported direct-engine build rule [copy-files]"),
                    "{case}: expected copy-files fallback reason, got: {reason}"
                );
                assert!(
                    reason.contains(&format!("dstSubfolderSpec=1 dstPath='{dst_path}'")),
                    "{case}: fallback reason must pinpoint dstSubfolderSpec=1 dstPath='{dst_path}', got: {reason}"
                );
            }
            other => panic!("{case}: expected Fallback for dstPath='{dst_path}', got {other:?}"),
        }
    }
}

#[test]
fn macos_rejects_wrapper_spec1_extensions_and_accepts_spec16_extensions_folder_path() {
    use crate::direct_macos::{
        preflight_direct_macos_eligibility, resolve_appex_embed_subdir_for_platform,
        DirectAutoPreflight,
    };
    use crate::pbxproj_build::{AppexEmbedSubdir, PbxProject};
    use std::fs;

    let td = tempfile::tempdir().unwrap();

    // Helper: rewrite SDKROOT from iphoneos -> macosx so the targets apply to ApplePlatform::MacOs.
    let make_macos_repo = |name: &str, dst_spec: &str, dst_path: &str| {
        let repo = td.path().join(name);
        let proj_dir = write_extensionkit_copy_files_fixture(
            &repo,
            "com.apple.product-type.extensionkit-extension",
            "SampleCaptureExt.appex",
            "wrapper.app-extension",
            dst_spec,
            dst_path,
        );
        let pbx_path = proj_dir.join("project.pbxproj");
        let pbx = fs::read_to_string(&pbx_path)
            .unwrap()
            .replace("SDKROOT = iphoneos;", "SDKROOT = macosx;");
        fs::write(&pbx_path, pbx).unwrap();
        (repo, proj_dir)
    };

    // 1. Negative: macOS target with dstSubfolderSpec=1 dstPath="Extensions" MUST be rejected
    //    (Wrapper on macOS is <App>.app/, not <App>.app/Contents/) and fall back with copy-files.
    let (mac_spec1_repo, mac_spec1_proj) = make_macos_repo("macos_spec1", "1", "Extensions");
    let proj_bad = PbxProject::parse_xcodeproj_for_platform(
        &mac_spec1_proj,
        "Debug",
        ApplePlatform::MacOs,
        None,
    )
    .unwrap();
    assert!(
        proj_bad.unsupported_inputs.iter().any(|u| {
            u.category == "copy-files"
                && u.item.contains(
                    "dependency product copied to dstSubfolderSpec=1 dstPath='Extensions'",
                )
        }),
        "macOS spec=1 dstPath='Extensions' must emit copy-files unsupported input: {:?}",
        proj_bad.unsupported_inputs
    );
    let host_bad = proj_bad
        .targets
        .iter()
        .find(|t| t.name == "SampleCapture")
        .unwrap();
    assert!(
        !host_bad.dep_embed_subdirs.contains_key("3302"),
        "rejected macOS spec=1 must not populate dep_embed_subdirs"
    );
    match preflight_direct_macos_eligibility(
        &mac_spec1_repo,
        None,
        "SampleCapture",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("unsupported direct-engine build rule [copy-files]")
                    && reason.contains("dstSubfolderSpec=1 dstPath='Extensions'"),
                "expected copy-files fallback on macOS spec=1 Extensions, got: {reason}"
            );
        }
        other => panic!("expected Fallback for macOS spec=1 Extensions, got {other:?}"),
    }

    // 2. Positive: macOS target with dstSubfolderSpec=16 dstPath="$(EXTENSIONS_FOLDER_PATH)"
    //    remains accepted as a copy-files rule and maps to `Contents/Extensions`.
    let (_mac_spec16_repo, mac_spec16_proj) =
        make_macos_repo("macos_spec16", "16", "$(EXTENSIONS_FOLDER_PATH)");
    let proj_ok = PbxProject::parse_xcodeproj_for_platform(
        &mac_spec16_proj,
        "Debug",
        ApplePlatform::MacOs,
        None,
    )
    .unwrap();
    assert!(
        !proj_ok
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "copy-files"),
        "macOS spec=16 $(EXTENSIONS_FOLDER_PATH) must not emit copy-files unsupported inputs: {:?}",
        proj_ok.unsupported_inputs
    );
    let host_ok = proj_ok
        .targets
        .iter()
        .find(|t| t.name == "SampleCapture")
        .unwrap();
    assert_eq!(
        host_ok.dep_embed_subdirs.get("3302"),
        Some(&AppexEmbedSubdir::Extensions)
    );
    assert_eq!(
        resolve_appex_embed_subdir_for_platform(
            host_ok,
            "3302",
            "com.apple.product-type.extensionkit-extension",
            ApplePlatform::MacOs,
        ),
        "Contents/Extensions"
    );
}

#[test]
fn conflicting_copy_files_embed_destinations_for_same_appex_fall_back() {
    use crate::direct_macos::{preflight_direct_macos_eligibility, DirectAutoPreflight};
    use crate::pbxproj_build::PbxProject;
    use std::fs;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("conflict");
    let proj_dir = write_extensionkit_copy_files_fixture(
        &repo,
        "com.apple.product-type.extensionkit-extension",
        "SampleCaptureExt.appex",
        "wrapper.app-extension",
        "1",
        "Extensions",
    );
    // Add a second CopyFiles phase embedding the exact same `.appex` (DD02) into PlugIns (spec=13).
    let pbx_path = proj_dir.join("project.pbxproj");
    let pbx = fs::read_to_string(&pbx_path)
        .unwrap()
        .replace(
            "BB03 = { isa = PBXBuildFile; fileRef = DD02; };",
            "BB03 = { isa = PBXBuildFile; fileRef = DD02; };\n\t\tBB04 = { isa = PBXBuildFile; fileRef = DD02; };",
        )
        .replace(
            "buildPhases = ( FF01, FF03, );",
            "buildPhases = ( FF01, FF03, FF04, );",
        )
        .replace(
            "P001 = {",
            r#"FF04 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = ( BB04, );
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		};
		P001 = {"#,
        );
    fs::write(&pbx_path, pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj_for_platform(
        &proj_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        None,
    )
    .unwrap();
    assert!(
        proj.unsupported_inputs.iter().any(|u| {
            u.category == "copy-files" && u.item.contains("conflicting appex embed destinations")
        }),
        "conflicting PlugIns vs Extensions copy-files phases must emit copy-files unsupported input: {:?}",
        proj.unsupported_inputs
    );
    match preflight_direct_macos_eligibility(
        &repo,
        None,
        "SampleCapture",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("unsupported direct-engine build rule [copy-files]")
                    && reason.contains("conflicting appex embed destinations"),
                "expected copy-files conflict fallback, got: {reason}"
            );
        }
        other => panic!("expected Fallback on conflicting embed destinations, got {other:?}"),
    }
}

#[test]
fn xcworkspace_cross_project_extensionkit_remaps_dep_embed_subdirs_and_detects_conflicts() {
    use crate::direct_macos::{
        preflight_direct_macos_eligibility, resolve_appex_embed_subdir_for_platform,
        DirectAutoPreflight,
    };
    use crate::pbxproj_build::{
        parse_xcworkspace_project_for_platform, AppexEmbedSubdir, LinuxProjectKind,
    };
    use std::fs;

    let td = tempfile::tempdir().unwrap();
    let make_ws = |name: &str, add_conflicting_plugin_phase: bool| {
        let root = td.path().join(name);
        fs::create_dir_all(root.join("AppSources")).unwrap();
        fs::create_dir_all(root.join("LocalWidgetSources")).unwrap();
        fs::create_dir_all(root.join("ExtKitSources")).unwrap();
        fs::write(
            root.join("AppSources/App.swift"),
            "@main struct SampleCaptureApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(
            root.join("LocalWidgetSources/LocalWidget.swift"),
            "public struct LocalWidgetEntry {}\n",
        )
        .unwrap();
        fs::write(
            root.join("ExtKitSources/Capture.swift"),
            "public struct CrossProjCapture {}\n",
        )
        .unwrap();

        let ext_proj_dir = root.join("ExtKit.xcodeproj");
        fs::create_dir_all(&ext_proj_dir).unwrap();
        let ext_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		E_A1 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "ExtKitSources/Capture.swift"; sourceTree = "<group>"; };
		E_B1 = { isa = PBXBuildFile; fileRef = E_A1; };
		E_D1 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = "SampleCaptureExt.appex"; sourceTree = BUILT_PRODUCTS_DIR; };
		E_G1 = { isa = PBXGroup; children = ( E_A1, E_D1, ); sourceTree = "<group>"; };
		E_S1 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( E_B1, ); runOnlyForDeploymentPostprocessing = 0; };
		E_C1 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		E_C2 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = SampleCaptureExt;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture.capture";
				GENERATE_INFOPLIST_FILE = YES;
				SKIP_INSTALL = YES;
			};
			name = Debug;
		};
		E_L1 = { isa = XCConfigurationList; buildConfigurations = ( E_C1, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		E_L2 = { isa = XCConfigurationList; buildConfigurations = ( E_C2, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		9901 = {
			isa = PBXNativeTarget;
			buildConfigurationList = E_L2;
			buildPhases = ( E_S1, );
			buildRules = ();
			dependencies = ();
			name = SampleCaptureExt;
			productName = SampleCaptureExt;
			productReference = E_D1;
			productType = "com.apple.product-type.extensionkit-extension";
		};
		E_P1 = {
			isa = PBXProject;
			buildConfigurationList = E_L1;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = E_G1;
			targets = ( 9901, );
		};
	};
	rootObject = E_P1;
}
"#;
        fs::write(ext_proj_dir.join("project.pbxproj"), ext_pbx).unwrap();

        let (extra_bf, extra_phase, phase_list) = if add_conflicting_plugin_phase {
            (
                "BB05 = { isa = PBXBuildFile; fileRef = RP01; };",
                r#"FF05 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = ( BB05, );
			name = "Conflicting Embed Cross-Project PlugIns";
			runOnlyForDeploymentPostprocessing = 0;
		};"#,
                "FF01, FF03, FF04, FF05,",
            )
        } else {
            ("", "", "FF01, FF03, FF04,")
        };

        let app_proj_dir = root.join("App.xcodeproj");
        fs::create_dir_all(&app_proj_dir).unwrap();
        let app_pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA01 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "AppSources/App.swift"; sourceTree = "<group>"; }};
		AA02 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "LocalWidgetSources/LocalWidget.swift"; sourceTree = "<group>"; }};
		EXT_REF = {{ isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = "ExtKit.xcodeproj"; sourceTree = "<group>"; }};
		BB01 = {{ isa = PBXBuildFile; fileRef = AA01; }};
		BB02 = {{ isa = PBXBuildFile; fileRef = AA02; }};
		BB03 = {{ isa = PBXBuildFile; fileRef = DD02; }};
		BB04 = {{ isa = PBXBuildFile; fileRef = RP01; }};
		{extra_bf}
		DD01 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SampleCapture.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		DD02 = {{ isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = LocalWidget.appex; sourceTree = BUILT_PRODUCTS_DIR; }};
		CP_EXT_TARGET = {{ isa = PBXContainerItemProxy; containerPortal = EXT_REF; proxyType = 1; remoteGlobalIDString = 9901; remoteInfo = SampleCaptureExt; }};
		CP_EXT_PROD = {{ isa = PBXContainerItemProxy; containerPortal = EXT_REF; proxyType = 2; remoteGlobalIDString = E_D1; remoteInfo = SampleCaptureExt; }};
		RP01 = {{ isa = PBXReferenceProxy; fileType = "wrapper.app-extension"; path = SampleCaptureExt.appex; remoteRef = CP_EXT_PROD; sourceTree = BUILT_PRODUCTS_DIR; }};
		TD_LOCAL_P = {{ isa = PBXContainerItemProxy; containerPortal = 4401; proxyType = 1; remoteGlobalIDString = 3302; remoteInfo = LocalWidget; }};
		TD_LOCAL = {{ isa = PBXTargetDependency; target = 3302; targetProxy = TD_LOCAL_P; }};
		TD_EXT = {{ isa = PBXTargetDependency; targetProxy = CP_EXT_TARGET; }};
		EE01 = {{ isa = PBXGroup; children = ( AA01, AA02, EXT_REF, DD01, DD02, RP01, ); sourceTree = "<group>"; }};
		FF01 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB01, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF02 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB02, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF03 = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = ( BB03, );
			name = "Embed Local PlugIns";
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF04 = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "Extensions";
			dstSubfolderSpec = 1;
			files = ( BB04, );
			name = "Embed Cross-Project ExtensionKit";
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{extra_phase}
		1101 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				GENERATE_INFOPLIST_FILE = YES;
			}};
			name = Debug;
		}};
		1102 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = SampleCapture;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture";
				GENERATE_INFOPLIST_FILE = YES;
			}};
			name = Debug;
		}};
		1103 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = LocalWidget;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture.localwidget";
				GENERATE_INFOPLIST_FILE = YES;
				SKIP_INSTALL = YES;
			}};
			name = Debug;
		}};
		2201 = {{ isa = XCConfigurationList; buildConfigurations = ( 1101, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		2202 = {{ isa = XCConfigurationList; buildConfigurations = ( 1102, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		2203 = {{ isa = XCConfigurationList; buildConfigurations = ( 1103, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		3301 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 2202;
			buildPhases = ( {phase_list} );
			buildRules = ();
			dependencies = ( TD_LOCAL, TD_EXT, );
			name = SampleCapture;
			productName = SampleCapture;
			productReference = DD01;
			productType = "com.apple.product-type.application";
		}};
		3302 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 2203;
			buildPhases = ( FF02, );
			buildRules = ();
			dependencies = ();
			name = LocalWidget;
			productName = LocalWidget;
			productReference = DD02;
			productType = "com.apple.product-type.app-extension";
		}};
		4401 = {{
			isa = PBXProject;
			buildConfigurationList = 2201;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = EE01;
			targets = ( 3301, 3302, );
		}};
	}};
	rootObject = 4401;
}}
"#
        );
        fs::write(app_proj_dir.join("project.pbxproj"), app_pbx).unwrap();

        let ws_dir = root.join("SampleCapture.xcworkspace");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::write(
            ws_dir.join("contents.xcworkspacedata"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:App.xcodeproj"></FileRef>
   <FileRef location = "group:ExtKit.xcodeproj"></FileRef>
</Workspace>
"#,
        )
        .unwrap();
        (root, ws_dir)
    };

    // 1. Clean two-project workspace: local PlugIns + cross-project ExtensionKit Extensions.
    let (clean_root, clean_ws) = make_ws("ws_clean", false);
    let resolved = parse_xcworkspace_project_for_platform(
        &clean_ws,
        None,
        Some("SampleCapture"),
        "Debug",
        ApplePlatform::IosSimulator,
        None,
    )
    .unwrap();
    assert!(
        resolved.merged_project.unsupported_inputs.is_empty(),
        "clean cross-project ExtensionKit workspace must have no unsupported inputs: {:?}",
        resolved.merged_project.unsupported_inputs
    );
    let host = resolved
        .merged_project
        .targets
        .iter()
        .find(|t| t.name == "SampleCapture")
        .unwrap();
    let local_widget_id = resolved
        .merged_project
        .targets
        .iter()
        .find(|t| t.name == "LocalWidget")
        .unwrap()
        .id
        .clone();
    let cross_capture_id = resolved
        .merged_project
        .targets
        .iter()
        .find(|t| t.name == "SampleCaptureExt")
        .unwrap()
        .id
        .clone();
    assert!(
        local_widget_id.contains("::") && cross_capture_id.contains("::"),
        "multi-project workspace must namespace target IDs: local={local_widget_id}, cross={cross_capture_id}"
    );
    assert_eq!(
        host.dep_embed_subdirs.get(&local_widget_id),
        Some(&AppexEmbedSubdir::PlugIns),
        "workspace id_remap must preserve local dep_embed_subdirs entry"
    );
    assert_eq!(
        host.dep_embed_subdirs.get(&cross_capture_id),
        Some(&AppexEmbedSubdir::Extensions),
        "cross-project dstSubfolderSpec=1 dstPath='Extensions' must populate dep_embed_subdirs"
    );
    assert_eq!(
        resolve_appex_embed_subdir_for_platform(
            host,
            &cross_capture_id,
            "com.apple.product-type.extensionkit-extension",
            ApplePlatform::IosSimulator,
        ),
        "Extensions"
    );
    assert_eq!(
        resolve_appex_embed_subdir_for_platform(
            host,
            &local_widget_id,
            "com.apple.product-type.app-extension",
            ApplePlatform::IosSimulator,
        ),
        "PlugIns"
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &clean_root,
            None,
            "SampleCapture",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace
        }
    );

    // 2. Conflicting cross-project CopyFiles phases for the same `.appex` proxy -> Fallback!
    let (conflict_root, _conflict_ws) = make_ws("ws_conflict", true);
    match preflight_direct_macos_eligibility(
        &conflict_root,
        None,
        "SampleCapture",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("unsupported direct-engine build rule [copy-files]")
                    && reason.contains("conflicting appex embed destinations"),
                "expected cross-project copy-files conflict fallback, got: {reason}"
            );
        }
        other => panic!("expected Fallback for cross-project embed conflict, got {other:?}"),
    }
}

#[test]
fn direct_progress_counters_track_targets_and_cas_hits() {
    use super::super::keys::{CasCounters, DirectProgressCounters};
    use std::sync::Arc;

    let progress = Arc::new(DirectProgressCounters::default());
    assert!(progress.snapshot().is_empty());

    progress.set_targets_total(3);
    progress.add_targets_total(2);
    let cas = CasCounters::with_progress(Some(Arc::clone(&progress)));
    // Setting active_target before compile starts must NOT advance targets_done yet.
    cas.set_active_target(Some("CoreKit"));
    let mid = progress.snapshot();
    assert_eq!(mid.targets_done, 0);
    assert_eq!(mid.targets_total, 5);
    assert_eq!(mid.active_target.as_deref(), Some("CoreKit"));

    cas.hit();
    cas.hit();
    cas.miss();
    // Completing the target AFTER compile succeeds increments targets_done.
    progress.record_target_done(Some("CoreKit"));
    progress.record_target_done(Some("AppMain"));

    let snap = progress.snapshot();
    assert!(!snap.is_empty());
    assert_eq!(snap.targets_done, 2);
    assert_eq!(snap.targets_total, 5);
    assert_eq!(snap.cache_hits, 2);
    assert_eq!(snap.cache_misses, 1);
    // A finished target is no longer active: the progress line must not show it as running.
    assert_eq!(snap.active_target, None);
    let finished: Vec<Option<String>> = progress
        .finished_targets_since(0)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        finished,
        vec![Some("CoreKit".to_string()), Some("AppMain".to_string())]
    );
    assert_eq!(progress.finished_targets_since(1).len(), 1);
    assert!(progress.finished_targets_since(9).is_empty());
}

#[test]
fn finishing_one_target_keeps_a_different_active_target() {
    use super::super::keys::DirectProgressCounters;

    // Targets build in parallel: when Models finishes while ShowcaseShaders compiles, the line
    // keeps ShowcaseShaders; when ShowcaseShaders itself finishes, the line drops it.
    let progress = DirectProgressCounters::default();
    progress.set_targets_total(2);
    progress.set_active_target(Some("ShowcaseShaders"));
    progress.record_target_done(Some("Models"));
    assert_eq!(
        progress.snapshot().active_target.as_deref(),
        Some("ShowcaseShaders")
    );
    progress.record_target_done(Some("ShowcaseShaders"));
    assert_eq!(progress.snapshot().active_target, None);
    progress.record_target_done(None);
    let last = progress.finished_targets_since(2);
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].0, None);
    assert_eq!(progress.finished_targets_since(0).len(), 3);
}

#[test]
fn coreml_codegen_language_swift_objc_and_none_are_eligible_while_bogus_falls_back() {
    use crate::direct_macos::{
        preflight_direct_macos_eligibility_with_developer_dir, DirectAutoPreflight,
    };
    use crate::pbxproj_build::LinuxProjectKind;
    use std::fs;

    // 1. Direct unit checks on `platform_inputs` for modeled vs unmodeled COREML_CODEGEN_LANGUAGE.
    for allowed in [
        "None",
        "none",
        "  NONE  ",
        "\"None\"",
        "$(inherited) None",
        "Swift",
        "swift",
        "Automatic",
        "automatic",
        // Generated Objective-C sources compile with the target's other sources.
        "Objective-C",
    ] {
        let mut t = target(&[("COREML_CODEGEN_LANGUAGE", allowed)]);
        t.product_type = "com.apple.product-type.application".into();
        t.ml_models.push("FilmGrain.mlmodel".into());
        let got = categories(&t, ApplePlatform::IosSimulator);
        assert!(
            got.is_empty(),
            "COREML_CODEGEN_LANGUAGE={allowed:?} must be accepted without unmodeled-setting: {got:?}"
        );
    }
    {
        let rejected = "Bogus";
        let mut t = target(&[("COREML_CODEGEN_LANGUAGE", rejected)]);
        t.product_type = "com.apple.product-type.application".into();
        t.ml_models.push("FilmGrain.mlmodel".into());
        let got = categories(&t, ApplePlatform::IosSimulator);
        assert!(
            got.iter()
                .any(|c| c == &format!("unmodeled-setting: COREML_CODEGEN_LANGUAGE = {rejected}")),
            "COREML_CODEGEN_LANGUAGE={rejected:?} must emit unmodeled-setting: {got:?}"
        );
    }

    // 2. End-to-end preflight on a `.xcodeproj` with `.mlmodel` + stub `DEVELOPER_DIR/usr/bin/coremlc`.
    let td = tempfile::tempdir().unwrap();
    let fake_dev = td.path().join("FakeDeveloper");
    fs::create_dir_all(fake_dev.join("usr/bin")).unwrap();
    fs::write(fake_dev.join("usr/bin/coremlc"), "#!/bin/sh\nexit 0\n").unwrap();

    let make_coreml_repo = |dir_name: &str, codegen_val: &str| {
        let repo = td.path().join(dir_name);
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::create_dir_all(repo.join("Models")).unwrap();
        fs::write(
            repo.join("Sources/App.swift"),
            "@main struct DemoApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(repo.join("Models/FilmGrain.mlmodel"), b"mlmodel").unwrap();
        let proj_dir = repo.join("Demo.xcodeproj");
        fs::create_dir_all(&proj_dir).unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA01 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/App.swift"; sourceTree = "<group>"; }};
		AA02 = {{ isa = PBXFileReference; lastKnownFileType = file.mlmodel; path = "Models/FilmGrain.mlmodel"; sourceTree = "<group>"; }};
		BB01 = {{ isa = PBXBuildFile; fileRef = AA01; }};
		BB02 = {{ isa = PBXBuildFile; fileRef = AA02; }};
		DD01 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE01 = {{ isa = PBXGroup; children = ( AA01, AA02, DD01, ); sourceTree = "<group>"; }};
		FF01 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB01, BB02, ); runOnlyForDeploymentPostprocessing = 0; }};
		1101 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				GENERATE_INFOPLIST_FILE = YES;
			}};
			name = Debug;
		}};
		1102 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = Demo;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.demo";
				GENERATE_INFOPLIST_FILE = YES;
				COREML_CODEGEN_LANGUAGE = "{codegen_val}";
			}};
			name = Debug;
		}};
		2201 = {{ isa = XCConfigurationList; buildConfigurations = ( 1101, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		2202 = {{ isa = XCConfigurationList; buildConfigurations = ( 1102, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		3301 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 2202;
			buildPhases = ( FF01, );
			buildRules = ();
			dependencies = ();
			name = Demo;
			productName = Demo;
			productReference = DD01;
			productType = "com.apple.product-type.application";
		}};
		4401 = {{
			isa = PBXProject;
			buildConfigurationList = 2201;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = EE01;
			targets = ( 3301, );
		}};
	}};
	rootObject = 4401;
}}
"#
        );
        fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
        repo
    };

    for (dir_name, val) in [
        ("coreml_none_title", "None"),
        ("coreml_none_lower", "none"),
        ("coreml_swift", "Swift"),
        ("coreml_auto", "Automatic"),
        ("coreml_objc", "Objective-C"),
    ] {
        let repo = make_coreml_repo(dir_name, val);
        assert_eq!(
            preflight_direct_macos_eligibility_with_developer_dir(
                &repo,
                None,
                "Demo",
                ApplePlatform::IosSimulator,
                "Debug",
                "build",
                false,
                false,
                false,
                &[],
                Some(&fake_dev),
                None,
            ),
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            },
            "COREML_CODEGEN_LANGUAGE={val:?} must be Eligible"
        );
    }

    {
        let (dir_name, val) = ("coreml_bogus", "Bogus");
        let repo = make_coreml_repo(dir_name, val);
        match preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            Some(&fake_dev),
            None,
        ) {
            DirectAutoPreflight::Fallback { reason } => {
                let expected = format!(
                    "unsupported direct-engine build rule [unmodeled-setting]: COREML_CODEGEN_LANGUAGE = {val}"
                );
                assert!(
                    reason.contains(&expected),
                    "expected fallback containing {expected:?}, got: {reason}"
                );
            }
            other => {
                panic!("COREML_CODEGEN_LANGUAGE={val:?} must return Fallback, got {other:?}")
            }
        }
    }
}

/// `build`, `run`, `hot` and `preview` print this reason; only some of them have
/// `--adhoc-inspect`, so it names no flag.
#[test]
fn device_build_without_signing_falls_back_with_a_reason_that_names_no_flag() {
    let td = tempfile::tempdir().unwrap();
    match crate::preflight_direct_macos_eligibility(
        td.path(),
        None,
        "App",
        ApplePlatform::Ios,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        crate::DirectAutoPreflight::Fallback { reason } => {
            assert!(reason.contains("Keychain"), "{reason}");
            assert!(!reason.contains("--"), "{reason}");
        }
        other => panic!("expected a fallback, got {other:?}"),
    }
}

#[test]
fn clang_and_swift_codegen_settings_are_modeled() {
    let t = target(&[
        ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES"),
        ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES"),
        ("GCC_FAST_MATH", "YES"),
        ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO"),
        ("SWIFT_WHOLE_MODULE_OPTIMIZATION", "YES"),
        ("SWIFT_ENABLE_TESTABILITY", "YES"),
        ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "off"),
        ("BUILD_LIBRARY_FOR_DISTRIBUTION", "YES"),
        // Read by `link_settings::dylib_install_name` (the default of the Ld option
        // CLANG_LD_DYLIB_INSTALL_NAME); it used to send the target to xcodebuild.
        ("LD_DYLIB_INSTALL_NAME", "@rpath/Kit.framework/Kit"),
    ]);
    assert!(
        unmodeled_settings(&t).is_empty(),
        "{:?}",
        unmodeled_settings(&t)
    );
}

#[test]
fn test_builds_assemble_every_app_in_the_graph_and_never_delegate_one() {
    use crate::direct_macos::hybrid_delegate::plan_hybrid_delegation;
    use crate::direct_macos::preflight::assembled_targets;
    let mk = |id: &str, product_type: &str| {
        let mut t = target(&[]);
        t.id = id.into();
        t.name = id.into();
        t.product_type = product_type.into();
        t
    };
    let tests = mk("Tests", "com.apple.product-type.bundle.unit-test");
    let host = mk("Host", "com.apple.product-type.application");
    let other = mk("Other", "com.apple.product-type.application");
    let fw = mk("Kit", "com.apple.product-type.framework");
    let order = [&tests, &host, &other, &fw];
    let ids = |v: Vec<&ResolvedPbxTarget>| v.iter().map(|t| t.id.clone()).collect::<Vec<_>>();
    assert_eq!(
        ids(assembled_targets(&tests, &order)),
        ["Tests", "Host", "Other"]
    );
    // An app build assembles only itself.
    assert_eq!(
        ids(assembled_targets(&host, &[&host, &other, &fw])),
        ["Host"]
    );

    // An issue on a second app of a test graph falls back; one on the framework is delegated.
    let issue = |t: &str| vec![UnsupportedInput::new("build-rule", Some(t), "rule")];
    let assembled = assembled_targets(&tests, &order);
    let plan = plan_hybrid_delegation(&assembled, &order, issue("Other"), true);
    assert!(plan.delegated_ids.is_empty() && plan.remaining.len() == 1);
    let plan = plan_hybrid_delegation(&assembled, &order, issue("Kit"), true);
    assert_eq!(plan.delegated_ids.into_iter().collect::<Vec<_>>(), ["Kit"]);
    assert!(plan.remaining.is_empty());
}

#[test]
fn archive_mode_runs_direct_only_for_signed_device_archives() {
    use crate::direct_macos::preflight::archive_or_build_mode_reason as reason;
    use ApplePlatform::{Ios, IosSimulator, MacOs};
    assert_eq!(reason("build", IosSimulator, false), None);
    assert_eq!(reason("archive", Ios, true), None);
    assert_eq!(reason("archive", MacOs, true), None);
    for (mode, platform, signed) in [
        ("archive", Ios, false),
        ("archive", MacOs, false),
        ("archive", IosSimulator, true),
        ("test", MacOs, true),
        ("testflight", Ios, true),
    ] {
        assert!(
            reason(mode, platform, signed).is_some(),
            "{mode} {platform:?} {signed}"
        );
    }
}
