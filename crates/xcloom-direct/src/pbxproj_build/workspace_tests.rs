use super::*;
use crate::pbxproj_build::parse_pbxproj_file_with_plutil_fallback;

fn meta(
    member_idx: usize,
    xcodeproj: &str,
    id: &str,
    name: &str,
    product: &str,
) -> MemberTargetMeta {
    meta_on(member_idx, xcodeproj, id, name, product, &[])
}

fn meta_on(
    member_idx: usize,
    xcodeproj: &str,
    id: &str,
    name: &str,
    product: &str,
    platform_families: &[PlatformFamily],
) -> MemberTargetMeta {
    MemberTargetMeta {
        member_idx,
        xcodeproj_norm: PathBuf::from(xcodeproj),
        orig_target_id: id.into(),
        orig_product_ref_id: Some(format!("{id}_PROD")),
        namespaced_id: format!("{xcodeproj}::{id}"),
        name: name.into(),
        product_name: product.into(),
        product_type: "com.apple.product-type.framework".into(),
        platform_families: platform_families.to_vec(),
    }
}

fn edge(
    portal: Option<&str>,
    remote_id: Option<&str>,
    remote_name: Option<&str>,
    product_file_name: Option<&str>,
) -> RawCrossProjectEdge {
    RawCrossProjectEdge {
        portal_xcodeproj: portal.map(PathBuf::from),
        remote_id: remote_id.map(str::to_string),
        remote_name: remote_name.map(str::to_string),
        product_file_name: product_file_name.map(str::to_string),
        emits_unsupported_marker: true,
        copy_files_dst: None,
    }
}

fn names(m: &EdgeMatch<'_>) -> Vec<String> {
    match m {
        EdgeMatch::Unique(u) => vec![format!("{}:{}", u.member_idx, u.orig_target_id)],
        EdgeMatch::Ambiguous(hits) => hits
            .iter()
            .map(|u| format!("{}:{}", u.member_idx, u.orig_target_id))
            .collect(),
        EdgeMatch::Unmatched => Vec::new(),
    }
}

/// A-2: a cross-project edge links only when exactly one target fits; the first tier with a hit
/// decides (id, then name, then product file name), and several hits in it are ambiguous.
#[test]
fn cross_project_edges_link_only_unique_matches() {
    let metas = [
        meta(0, "/ws/App/App.xcodeproj", "APP", "App", "App"),
        meta(1, "/ws/A/Core.xcodeproj", "CORE_A", "Core", "Core"),
        // A second target in the same project whose product name is the first one's name.
        meta(1, "/ws/A/Core.xcodeproj", "SHIM_A", "CoreShim", "Core"),
        meta(2, "/ws/B/Core.xcodeproj", "CORE_B", "Core", "Core"),
    ];
    let cases: &[(&str, RawCrossProjectEdge, &[&str], bool)] = &[
        (
            "implicit product reference produced by two sibling projects",
            edge(None, None, None, Some("Core.framework")),
            &["1:CORE_A", "1:SHIM_A", "2:CORE_B"],
            true,
        ),
        (
            "portal + remote id picks the one target even when names collide",
            edge(
                Some("/ws/A/Core.xcodeproj"),
                Some("SHIM_A"),
                Some("Core"),
                None,
            ),
            &["1:SHIM_A"],
            false,
        ),
        (
            "product reference id resolves like a target id",
            edge(
                Some("/ws/B/Core.xcodeproj"),
                Some("CORE_B_PROD"),
                None,
                None,
            ),
            &["2:CORE_B"],
            false,
        ),
        (
            "remote name shared by two targets of the portal project",
            edge(
                Some("/ws/A/Core.xcodeproj"),
                Some("GONE"),
                Some("Core"),
                None,
            ),
            &["1:CORE_A", "1:SHIM_A"],
            true,
        ),
        (
            "a portal whose file name two members share does not match by file name",
            edge(
                Some("/elsewhere/Core.xcodeproj"),
                Some("CORE_A"),
                None,
                None,
            ),
            &[],
            false,
        ),
        (
            "nothing named",
            edge(None, None, None, Some("Missing.framework")),
            &[],
            false,
        ),
    ];
    for (label, e, want, ambiguous) in cases {
        let got = match_cross_project_edge(&metas, 0, None, e);
        assert_eq!(names(&got), *want, "{label}");
        assert_eq!(
            matches!(got, EdgeMatch::Ambiguous(_)),
            *ambiguous,
            "{label}"
        );
    }
    // A target never matches its own member.
    let own = match_cross_project_edge(
        &metas,
        2,
        None,
        &edge(None, None, None, Some("Core.framework")),
    );
    assert_eq!(names(&own), ["1:CORE_A", "1:SHIM_A"]);
}

/// A-2: several targets producing the same file are narrowed to those that can build for the
/// requester's platform family; one survivor links, several stay ambiguous.
#[test]
fn cross_project_edges_narrow_to_the_requester_platform() {
    use PlatformFamily::{Ios, MacOs, WatchOs};
    let core = edge(None, None, None, Some("Core.framework"));
    let per_platform = [
        meta_on(0, "/ws/App/App.xcodeproj", "APP", "App", "App", &[Ios]),
        meta_on(
            1,
            "/ws/Core/Core.xcodeproj",
            "C_IOS",
            "Core iOS",
            "Core",
            &[Ios],
        ),
        meta_on(
            1,
            "/ws/Core/Core.xcodeproj",
            "C_MAC",
            "Core macOS",
            "Core",
            &[MacOs],
        ),
    ];
    let pick = |metas: &[MemberTargetMeta], req: Option<PlatformFamily>| {
        let got = match_cross_project_edge(metas, 0, req, &core);
        (names(&got), matches!(got, EdgeMatch::Ambiguous(_)))
    };
    assert_eq!(
        pick(&per_platform, Some(Ios)),
        (vec!["1:C_IOS".into()], false)
    );
    assert_eq!(
        pick(&per_platform, Some(MacOs)),
        (vec!["1:C_MAC".into()], false)
    );
    // A requester whose platform is unknown cannot narrow.
    assert_eq!(
        pick(&per_platform, None),
        (vec!["1:C_IOS".into(), "1:C_MAC".into()], true)
    );
    // No candidate builds for watchOS: every hit is reported.
    assert_eq!(
        pick(&per_platform, Some(WatchOs)),
        (vec!["1:C_IOS".into(), "1:C_MAC".into()], true)
    );

    let same_platform = [
        meta_on(0, "/ws/App/App.xcodeproj", "APP", "App", "App", &[Ios]),
        meta_on(1, "/ws/A/Core.xcodeproj", "CORE_A", "Core", "Core", &[Ios]),
        meta_on(
            2,
            "/ws/B/Core.xcodeproj",
            "CORE_B",
            "Core",
            "Core",
            &[Ios, MacOs],
        ),
        meta_on(
            2,
            "/ws/B/Core.xcodeproj",
            "CORE_W",
            "CoreWatch",
            "Core",
            &[WatchOs],
        ),
    ];
    assert_eq!(
        pick(&same_platform, Some(Ios)),
        (vec!["1:CORE_A".into(), "2:CORE_B".into()], true)
    );
    assert_eq!(
        pick(&same_platform, Some(MacOs)),
        (vec!["2:CORE_B".into()], false)
    );

    // A target that declares no platform stays a candidate on every platform.
    let undeclared = [
        meta_on(0, "/ws/App/App.xcodeproj", "APP", "App", "App", &[MacOs]),
        meta_on(1, "/ws/Core/Core.xcodeproj", "C_ANY", "Core", "Core", &[]),
        meta_on(
            1,
            "/ws/Core/Core.xcodeproj",
            "C_IOS",
            "Core iOS",
            "Core",
            &[Ios],
        ),
        meta_on(
            2,
            "/ws/More/More.xcodeproj",
            "C_MAC",
            "Core macOS",
            "Core",
            &[MacOs],
        ),
    ];
    assert_eq!(
        pick(&undeclared, Some(MacOs)),
        (vec!["1:C_ANY".into(), "2:C_MAC".into()], true)
    );
    assert_eq!(
        pick(&undeclared, Some(Ios)),
        (vec!["1:C_ANY".into(), "1:C_IOS".into()], true)
    );
}

#[test]
fn workspace_remaps_colliding_test_target_ids_and_drops_stale_entries() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let ws_dir = root.join("Colliding.xcworkspace");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Alpha/Alpha.xcodeproj"></FileRef>
   <FileRef location = "group:Beta/Beta.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();

    // Both member projects intentionally reuse the exact same raw target IDs (`T_APP`, `T_TST`),
    // identical `PRODUCT_NAME = SharedApp`, identical `SUPPORTED_PLATFORMS`, identical flat
    // `TEST_HOST`, and zero `PBXTargetDependency` — so `TestTargetID` is the SOLE disambiguator!
    // Each also includes a stale `TargetAttributes` entry (`T_STALE -> T_MISSING`) that must be
    // dropped on namespace remapping.
    for (dir, target_suffix) in [("Alpha", "Alpha"), ("Beta", "Beta")] {
        let proj_dir = root.join(dir);
        let xp = proj_dir.join(format!("{dir}.xcodeproj"));
        fs::create_dir_all(&xp).unwrap();
        fs::write(proj_dir.join("App.swift"), "struct App {}\n").unwrap();
        fs::write(proj_dir.join("Tests.swift"), "import XCTest\n").unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {{
		ROOT = {{
			isa = PBXProject;
			attributes = {{
				TargetAttributes = {{
					T_TST = {{ TestTargetID = T_APP; }};
					T_STALE = {{ TestTargetID = T_MISSING; }};
				}};
			}};
			buildConfigurationList = P_CL;
			mainGroup = GRP;
			targets = ( T_APP, T_TST );
		}};
		GRP = {{ isa = PBXGroup; children = ( F_APP, F_TST ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; }};
		F_TST = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests.swift; sourceTree = "<group>"; }};
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_TST = {{ isa = PBXBuildFile; fileRef = F_TST; }};
		PH_AS = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP ); }};
		PH_TS = {{ isa = PBXSourcesBuildPhase; files = ( BF_TST ); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_AS );
			dependencies = ();
			name = SharedApp{target_suffix};
			productName = SharedApp;
			productType = "com.apple.product-type.application";
		}};
		T_TST = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_TST;
			buildPhases = ( PH_TS );
			dependencies = ();
			name = SharedTests{target_suffix};
			productName = SharedTests{target_suffix};
			productType = "com.apple.product-type.bundle.unit-test";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.{target_suffix}"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = SharedApp; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
		CFG_TST = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = SharedTests{target_suffix}; TEST_HOST = "$(BUILT_PRODUCTS_DIR)/SharedApp.app/SharedApp"; }}; name = Debug; }};
		CL_TST = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_TST ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    }

    let graph = parse_xcworkspace_project_for_platform(
        &ws_dir,
        Some(root),
        None,
        "Debug",
        xcloom_core::config::ApplePlatform::IosSimulator,
        Some("26.0"),
    )
    .unwrap();
    let merged = &graph.merged_project;

    // Stale un-namespaced entries must be dropped; only the 2 namespaced test->host entries remain.
    assert_eq!(
        merged.test_target_ids.len(),
        2,
        "{:?}",
        merged.test_target_ids
    );
    assert!(
        !merged.test_target_ids.contains_key("T_STALE"),
        "stale un-namespaced TestTargetID must be dropped"
    );

    let alpha_tst = merged
        .targets
        .iter()
        .find(|t| t.name == "SharedTestsAlpha")
        .unwrap();
    let beta_tst = merged
        .targets
        .iter()
        .find(|t| t.name == "SharedTestsBeta")
        .unwrap();
    assert_eq!(
        merged
            .resolve_host_app_target_for_test(alpha_tst)
            .unwrap()
            .name,
        "SharedAppAlpha"
    );
    assert_eq!(
        merged
            .resolve_host_app_target_for_test(beta_tst)
            .unwrap()
            .name,
        "SharedAppBeta",
        "Beta test target must disambiguate to Beta app via namespaced TestTargetID, not declaration-order Alpha"
    );
}

#[test]
fn cross_project_copy_files_object_version_77_dst_subfolder_positive_and_fail_closed() {
    let run_case = |copy_phase_attrs: &str| {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let ws_dir = root.join("CrossProj.xcworkspace");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::write(
            ws_dir.join("contents.xcworkspacedata"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Host/Host.xcodeproj"></FileRef>
   <FileRef location = "group:Ext/Ext.xcodeproj"></FileRef>
</Workspace>
"#,
        )
        .unwrap();

        let ext_dir = root.join("Ext");
        let ext_xp = ext_dir.join("Ext.xcodeproj");
        fs::create_dir_all(&ext_xp).unwrap();
        fs::write(ext_dir.join("Ext.swift"), "struct Ext {}\n").unwrap();
        fs::write(
            ext_xp.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_EXT ); };
		GRP = { isa = PBXGroup; children = ( F_EXT, F_PROD ); sourceTree = "<group>"; };
		F_EXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Ext.swift; sourceTree = "<group>"; };
		F_PROD = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = ShareExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		BF_EXT = { isa = PBXBuildFile; fileRef = F_EXT; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_EXT ); };
		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_EXT;
			buildPhases = ( PH_SRC );
			dependencies = ();
			name = ShareExt;
			productName = ShareExt;
			productReference = F_PROD;
			productType = "com.apple.product-type.app-extension";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; PRODUCT_BUNDLE_IDENTIFIER = "com.example.host.ext"; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_EXT = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = ShareExt; }; name = Debug; };
		CL_EXT = { isa = XCConfigurationList; buildConfigurations = ( CFG_EXT ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#,
        )
        .unwrap();

        let host_dir = root.join("Host");
        let host_xp = host_dir.join("Host.xcodeproj");
        fs::create_dir_all(&host_xp).unwrap();
        fs::write(host_dir.join("Host.swift"), "struct Host {}\n").unwrap();
        let host_pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {{
		ROOT = {{ isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_HOST ); }};
		GRP = {{ isa = PBXGroup; children = ( F_HOST, F_EXT_PROD ); sourceTree = "<group>"; }};
		F_HOST = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Host.swift; sourceTree = "<group>"; }};
		F_EXT_PROD = {{ isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = ShareExt.appex; sourceTree = BUILT_PRODUCTS_DIR; }};
		BF_HOST = {{ isa = PBXBuildFile; fileRef = F_HOST; }};
		BF_EMBED = {{ isa = PBXBuildFile; fileRef = F_EXT_PROD; }};
		PH_SRC = {{ isa = PBXSourcesBuildPhase; files = ( BF_HOST ); }};
		PH_COPY = {{ isa = PBXCopyFilesBuildPhase; dstPath = ""; {copy_phase_attrs} files = ( BF_EMBED ); }};
		T_HOST = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_HOST;
			buildPhases = ( PH_SRC, PH_COPY );
			dependencies = ();
			name = HostApp;
			productName = HostApp;
			productType = "com.apple.product-type.application";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; PRODUCT_BUNDLE_IDENTIFIER = "com.example.host"; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_HOST = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = HostApp; }}; name = Debug; }};
		CL_HOST = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_HOST ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
        );
        fs::write(host_xp.join("project.pbxproj"), host_pbx).unwrap();

        parse_xcworkspace_project_for_platform(
            &ws_dir,
            Some(root),
            None,
            "Debug",
            xcloom_core::config::ApplePlatform::IosSimulator,
            Some("27.0"),
        )
        .unwrap()
    };

    // Positive: objectVersion=77 `dstSubfolder = PlugIns` embeds cross-project appex cleanly.
    let ok_graph = run_case("dstSubfolder = PlugIns;");
    let ok_merged = &ok_graph.merged_project;
    assert!(
        !ok_merged
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "copy-files"),
        "cross-project dstSubfolder=PlugIns must have zero copy-files issues: {:?}",
        ok_merged.unsupported_inputs
    );
    let host_tgt = ok_merged
        .targets
        .iter()
        .find(|t| t.name == "HostApp")
        .unwrap();
    let ext_tgt = ok_merged
        .targets
        .iter()
        .find(|t| t.name == "ShareExt")
        .unwrap();
    assert!(
        host_tgt.dependency_target_ids.contains(&ext_tgt.id),
        "HostApp must link cross-project dependency on ShareExt"
    );
    assert_eq!(
        host_tgt.dep_embed_subdirs.get(&ext_tgt.id),
        Some(&crate::pbxproj_build::AppexEmbedSubdir::PlugIns)
    );

    // Negative 1: unknown `dstSubfolder` fails closed.
    let unknown_graph = run_case("dstSubfolder = MadeUp;");
    assert!(
        unknown_graph
            .merged_project
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "copy-files" && u.item.contains("unknown dstSubfolder='MadeUp'")),
        "unknown cross-project dstSubfolder must fail closed: {:?}",
        unknown_graph.merged_project.unsupported_inputs
    );

    // Negative 2: conflicting `dstSubfolder` + `dstSubfolderSpec` fails closed.
    let conflict_graph = run_case("dstSubfolder = PlugIns; dstSubfolderSpec = 10;");
    assert!(
        conflict_graph
            .merged_project
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "copy-files" && u.item.contains("conflicting")),
        "conflicting cross-project dstSubfolder must fail closed: {:?}",
        conflict_graph.merged_project.unsupported_inputs
    );
}

#[test]
fn missing_base_configuration_reference_xcconfig_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let xp = root.join("BookPlayer.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::write(root.join("App.swift"), "struct App {}\n").unwrap();

    // Mirrors BookPlayer: BuildConfiguration/Debug.xcconfig is referenced via
    // baseConfigurationReference but missing on disk (only Debug.template.xcconfig exists).
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); };
		GRP = { isa = PBXGroup; children = ( F_APP, F_CFG ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		F_CFG = { isa = PBXFileReference; lastKnownFileType = text.xcconfig; name = Debug.xcconfig; path = BuildConfiguration/Debug.xcconfig; sourceTree = SOURCE_ROOT; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC );
			dependencies = ();
			name = BookPlayer;
			productName = BookPlayer;
			productType = "com.apple.product-type.application";
		};
		P_CFG = {
			isa = XCBuildConfiguration;
			baseConfigurationReference = F_CFG;
			buildSettings = {
				SDKROOT = iphoneos;
				PRODUCT_BUNDLE_IDENTIFIER = "$(BP_BUNDLE_IDENTIFIER)";
			};
			name = Debug;
		};
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			baseConfigurationReference = F_CFG;
			buildSettings = { PRODUCT_NAME = BookPlayer; };
			name = Debug;
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    let pbx_path = xp.join("project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();

    // Missing Debug.xcconfig must fail closed instead of silently leaving $(BP_BUNDLE_IDENTIFIER).
    let err = PbxProject::parse_xcodeproj(&pbx_path, "Debug")
        .expect_err("missing baseConfigurationReference .xcconfig must fail closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("baseConfigurationReference") && msg.contains("Debug.xcconfig"),
        "expected missing .xcconfig path in error, got: {msg}"
    );

    // Owned `resolve_config_list` counterpart must also fail closed identically.
    let parsed_doc = parse_pbxproj_file_with_plutil_fallback(&pbx_path, None).unwrap();
    let objects = parsed_doc
        .as_dict()
        .unwrap()
        .get("objects")
        .unwrap()
        .as_dict()
        .unwrap();
    let mut file_paths = std::collections::BTreeMap::new();
    file_paths.insert(
        "F_CFG".to_string(),
        root.join("BuildConfiguration/Debug.xcconfig"),
    );
    let mut stack = crate::xcconfig::SettingsStack::new();
    let owned_err = crate::pbxproj_build::resolve_config_list(
        objects,
        "P_CL",
        "Debug",
        &file_paths,
        &std::collections::BTreeMap::new(),
        root,
        &mut stack,
    )
    .expect_err("owned resolve_config_list must fail closed on missing .xcconfig");
    assert!(
        format!("{owned_err:#}").contains("Debug.xcconfig"),
        "{owned_err:#}"
    );

    // Once Debug.xcconfig exists on disk, parsing succeeds and expands BP_BUNDLE_IDENTIFIER.
    fs::create_dir_all(root.join("BuildConfiguration")).unwrap();
    fs::write(
        root.join("BuildConfiguration/Debug.xcconfig"),
        "BP_BUNDLE_IDENTIFIER = com.example.bookplayer\n",
    )
    .unwrap();
    let proj = PbxProject::parse_xcodeproj(&pbx_path, "Debug").unwrap();
    let app = proj
        .targets
        .iter()
        .find(|t| t.name == "BookPlayer")
        .unwrap();
    assert_eq!(app.bundle_id, "com.example.bookplayer");
}

#[test]
fn target_level_missing_base_xcconfig_is_scoped_to_that_target_only() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let xp = root.join("TwoTargets.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::write(root.join("Tool.swift"), "struct Tool {}\n").unwrap();
    fs::write(root.join("ToolB.swift"), "struct ToolB {}\n").unwrap();

    // Mirrors Xcode 27.2: project has no missing .xcconfig, `Tool` has valid settings, while
    // unused sibling `ToolB` references a missing `Other.xcconfig`.
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_A, T_B ); };
		GRP = { isa = PBXGroup; children = ( F_A, F_B, F_OTHER ); sourceTree = "<group>"; };
		F_A = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tool.swift; sourceTree = "<group>"; };
		F_B = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ToolB.swift; sourceTree = "<group>"; };
		F_OTHER = { isa = PBXFileReference; lastKnownFileType = text.xcconfig; name = Other.xcconfig; path = Configs/Other.xcconfig; sourceTree = SOURCE_ROOT; };
		BF_A = { isa = PBXBuildFile; fileRef = F_A; };
		BF_B = { isa = PBXBuildFile; fileRef = F_B; };
		PH_A = { isa = PBXSourcesBuildPhase; files = ( BF_A ); };
		PH_B = { isa = PBXSourcesBuildPhase; files = ( BF_B ); };
		T_A = { isa = PBXNativeTarget; buildConfigurationList = CL_A; buildPhases = ( PH_A ); dependencies = (); name = Tool; productName = Tool; productType = "com.apple.product-type.application"; };
		T_B = { isa = PBXNativeTarget; buildConfigurationList = CL_B; buildPhases = ( PH_B ); dependencies = (); name = ToolB; productName = ToolB; productType = "com.apple.product-type.application"; };
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_A = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Tool; PRODUCT_BUNDLE_IDENTIFIER = "com.example.tool"; }; name = Debug; };
		CL_A = { isa = XCConfigurationList; buildConfigurations = ( CFG_A ); defaultConfigurationName = Debug; };
		CFG_B = { isa = XCBuildConfiguration; baseConfigurationReference = F_OTHER; buildSettings = { PRODUCT_NAME = ToolB; PRODUCT_BUNDLE_IDENTIFIER = "$(TOOLB_ID)"; }; name = Debug; };
		CL_B = { isa = XCConfigurationList; buildConfigurations = ( CFG_B ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    let pbx_path = xp.join("project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();

    // Parsing the project succeeds so building unrelated `Tool` is NOT blocked by `ToolB`.
    let proj = PbxProject::parse_xcodeproj(&pbx_path, "Debug").expect(
        "target-level missing .xcconfig on sibling target must not fail whole project parse",
    );
    let tool = proj.targets.iter().find(|t| t.name == "Tool").unwrap();
    let tool_b = proj.targets.iter().find(|t| t.name == "ToolB").unwrap();

    let tool_issues = collect_plan_unsupported_inputs(&proj, tool, &[tool]);
    assert!(
        tool_issues.is_empty(),
        "building unrelated target Tool must have zero issues when ToolB misses Other.xcconfig: {tool_issues:?}"
    );

    let tool_b_issues = collect_plan_unsupported_inputs(&proj, tool_b, &[tool_b]);
    assert!(
        tool_b_issues.iter().any(|u| {
            u.category == "missing-xcconfig"
                && u.target.as_deref() == Some("ToolB")
                && u.item.contains("baseConfigurationReference")
                && u.item.contains("Other.xcconfig")
        }),
        "building ToolB must fail closed with missing-xcconfig naming Other.xcconfig: {tool_b_issues:?}"
    );
    let rule = crate::unsupported::lookup_fallback_rule("missing-xcconfig")
        .expect("missing-xcconfig must have a canonical fallback rule");
    assert_eq!(
        rule.attribution,
        crate::unsupported::FallbackAttribution::AppRepoDocs
    );

    // Creating Configs/Other.xcconfig clears ToolB's issue and expands TOOLB_ID.
    fs::create_dir_all(root.join("Configs")).unwrap();
    fs::write(
        root.join("Configs/Other.xcconfig"),
        "TOOLB_ID = com.example.toolb\n",
    )
    .unwrap();
    let proj_ok = PbxProject::parse_xcodeproj(&pbx_path, "Debug").unwrap();
    let tool_b_ok = proj_ok.targets.iter().find(|t| t.name == "ToolB").unwrap();
    assert!(collect_plan_unsupported_inputs(&proj_ok, tool_b_ok, &[tool_b_ok]).is_empty());
    assert_eq!(tool_b_ok.bundle_id, "com.example.toolb");
}

#[test]
fn pure_spm_xcodeproj_next_to_sibling_podfile_skips_cocoapods_unsupported_input() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::write(root.join("App.swift"), "struct App {}\n").unwrap();
    fs::write(
        root.join("Podfile"),
        "platform :ios, '13.0'\ntarget 'FLEXample' do\n  project 'FLEXample-Cocoapods'\nend\n",
    )
    .unwrap();

    // Pure-SPM project next to sibling Podfile targeting FLEXample-Cocoapods.
    let spm_xp = root.join("FLEXample-SPM.xcodeproj");
    fs::create_dir_all(&spm_xp).unwrap();
    let spm_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); };
		GRP = { isa = PBXGroup; children = ( F_APP, F_ORPHAN ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		F_ORPHAN = { isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-FLEXample.a"; sourceTree = BUILT_PRODUCTS_DIR; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		T_APP = { isa = PBXNativeTarget; buildConfigurationList = CL_APP; buildPhases = ( PH_SRC ); dependencies = (); name = FLEXample; productName = FLEXample; productType = "com.apple.product-type.application"; };
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.flex"; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = FLEXample; }; name = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(spm_xp.join("project.pbxproj"), spm_pbx).unwrap();
    let spm_proj = PbxProject::parse_xcodeproj(&spm_xp, "Debug").unwrap();
    assert!(
        !spm_proj
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "cocoapods"),
        "pure-SPM .xcodeproj next to sibling Podfile must not record cocoapods unsupported_input: {:?}",
        spm_proj.unsupported_inputs
    );

    // CocoaPods project targeted by Podfile still records cocoapods unsupported_input.
    let pods_xp = root.join("FLEXample-Cocoapods.xcodeproj");
    fs::create_dir_all(&pods_xp).unwrap();
    let pods_pbx = spm_pbx.replace(
        "buildPhases = ( PH_SRC );",
        "buildPhases = ( PH_CP, PH_SRC );",
    ).replace(
        "PH_SRC = {",
        "PH_CP = { isa = PBXShellScriptBuildPhase; name = \"[CP] Check Pods Manifest.lock\"; shellScript = \"echo ok\"; };\n\t\tPH_SRC = {",
    );
    fs::write(pods_xp.join("project.pbxproj"), pods_pbx).unwrap();
    let pods_proj = PbxProject::parse_xcodeproj(&pods_xp, "Debug").unwrap();
    assert!(
        pods_proj
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "cocoapods"),
        "CocoaPods .xcodeproj must still record cocoapods unsupported_input: {:?}",
        pods_proj.unsupported_inputs
    );
}
