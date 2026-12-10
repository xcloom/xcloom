//! Real `actool` T1 oracle verifying:
//! 1. A WidgetKit `.appex` target with namespaced (`provides-namespace: true`)
//!    `ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME = Colors/WidgetBackground` and
//!    non-namespaced group `ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = AccentColor` compiles
//!    cleanly through Direct Engine's real `actool` path (`ASSETCATALOG_COMPILER_OPTIMIZATION =
//!    space`, verified via `Assets.car` `Authoring Tool` containing `CoreThemeDefinition`) and
//!    emits `GeneratedAssetSymbols.swift` with framework extensions when
//!    `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS = YES`.
//! 2. The partial `Info.plist` keys merged into the built `.appex/Info.plist` match a direct
//!    reference invocation of real `/usr/bin/xcrun actool --widget-background-color ...`.
//! 3. The `xcloom-car` fast path (default optimization, verified via `Assets.car` `Authoring Tool`
//!    starting with `@(#)PROGRAM:xcloom-car`) produces identical `Info.plist` color keys and
//!    `Assets.car` color renditions verified by real `/usr/bin/xcrun assetutil --info`.
//! 4. `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS` (default `YES`) and
//!    `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS` (default `NO`) plus
//!    bare-name omission inside `provides-namespace: true` folders match real Xcode `actool`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use plist::Value as PlistValue;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

struct AssetUtilSummary {
    authoring_tool: String,
    asset_storage_version: String,
    color_names: Vec<String>,
}

struct WidgetFixtureOpts<'a> {
    asset_optimization: Option<&'a str>,
    widget_bg_setting: &'a str,
    accent_setting: &'a str,
    generate_asset_symbols: Option<&'a str>,
    generate_symbol_extensions: Option<&'a str>,
    widget_body_expr: &'a str,
}

fn write_color_set(parent: &Path, name: &str, r: &str, g: &str, b: &str) {
    let dir = parent.join(format!("{name}.colorset"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("Contents.json"),
        format!(
            r#"{{
  "colors": [
    {{
      "color": {{
        "color-space": "srgb",
        "components": {{
          "alpha": "1.000",
          "blue": "{b}",
          "green": "{g}",
          "red": "{r}"
        }}
      }},
      "idiom": "universal"
    }}
  ],
  "info": {{
    "author": "xcode",
    "version": 1
  }}
}}"#
        ),
    )
    .unwrap();
}

fn write_group_dir(parent: &Path, name: &str, provides_namespace: bool) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).unwrap();
    let contents = if provides_namespace {
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#
    } else {
        r#"{"info":{"author":"xcode","version":1}}"#
    };
    fs::write(dir.join("Contents.json"), contents).unwrap();
    dir
}

fn write_widget_assets_fixture(repo: &Path, cfg: &WidgetFixtureOpts<'_>) {
    fs::create_dir_all(repo.join("WidgetHostApp")).unwrap();
    fs::create_dir_all(repo.join("WidgetExt")).unwrap();

    fs::write(
        repo.join("WidgetHostApp/AppMain.swift"),
        r#"import SwiftUI

@main
struct WidgetHostAppMain: App {
    var body: some Scene {
        WindowGroup {
            Text("Widget Host")
        }
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("WidgetExt/WidgetExt.swift"),
        format!(
            r#"import SwiftUI
import WidgetKit

struct SampleEntry: TimelineEntry {{
    let date: Date
}}

struct SampleProvider: TimelineProvider {{
    func placeholder(in context: Context) -> SampleEntry {{
        SampleEntry(date: .now)
    }}
    func getSnapshot(in context: Context, completion: @escaping (SampleEntry) -> Void) {{
        completion(SampleEntry(date: .now))
    }}
    func getTimeline(in context: Context, completion: @escaping (Timeline<SampleEntry>) -> Void) {{
        completion(Timeline(entries: [SampleEntry(date: .now)], policy: .never))
    }}
}}

struct SampleWidget: Widget {{
    let kind = "SampleWidget"
    var body: some WidgetConfiguration {{
        StaticConfiguration(kind: kind, provider: SampleProvider()) {{ _ in
            {body}
        }}
    }}
}}

@main
struct WidgetExtBundle: WidgetBundle {{
    var body: some Widget {{
        SampleWidget()
    }}
}}
"#,
            body = cfg.widget_body_expr
        ),
    )
    .unwrap();

    let catalog = repo.join("WidgetExt/Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let ns_colors = write_group_dir(&catalog, "Colors", true);
    write_color_set(&ns_colors, "WidgetBackground", "0.100", "0.250", "0.450");
    let plain_group = write_group_dir(&catalog, "Common", false);
    write_color_set(&plain_group, "AccentColor", "0.850", "0.200", "0.150");
    let dotted_ns = write_group_dir(&catalog, "v2.0", true);
    write_color_set(&dotted_ns, "Bg", "0.200", "0.350", "0.500");
    let dotted_reset = write_group_dir(&catalog, "Theme.Reset", false);
    write_color_set(&dotted_reset, "ResetColor", "0.400", "0.400", "0.400");

    let host_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key>
	<string>$(CURRENT_PROJECT_VERSION)</string>
</dict>
</plist>
"#;
    let ext_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Widget Ext</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>XPC!</string>
	<key>CFBundleShortVersionString</key>
	<string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key>
	<string>$(CURRENT_PROJECT_VERSION)</string>
	<key>NSExtension</key>
	<dict>
		<key>NSExtensionPointIdentifier</key>
		<string>com.apple.widgetkit-extension</string>
	</dict>
</dict>
</plist>
"#;
    fs::write(repo.join("WidgetHostApp/Info.plist"), host_plist).unwrap();
    fs::write(repo.join("WidgetExt/Info.plist"), ext_plist).unwrap();

    let mut extra_settings = String::new();
    if let Some(opt) = cfg.asset_optimization {
        extra_settings.push_str(&format!(
            "\t\t\t\tASSETCATALOG_COMPILER_OPTIMIZATION = {opt};\n"
        ));
    }
    if let Some(gen_syms) = cfg.generate_asset_symbols {
        extra_settings.push_str(&format!(
            "\t\t\t\tASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS = \"{gen_syms}\";\n"
        ));
    }
    if let Some(gen_exts) = cfg.generate_symbol_extensions {
        extra_settings.push_str(&format!(
            "\t\t\t\tASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS = {gen_exts};\n"
        ));
    }

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA0000000000000000000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "WidgetHostApp/AppMain.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000002 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "WidgetExt/WidgetExt.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000003 = {{ isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = "WidgetExt/Assets.xcassets"; sourceTree = "<group>"; }};
		AA0000000000000000000004 = {{ isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "WidgetHostApp/Info.plist"; sourceTree = "<group>"; }};
		AA0000000000000000000005 = {{ isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "WidgetExt/Info.plist"; sourceTree = "<group>"; }};

		AB0000000000000000000001 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000001; }};
		AB0000000000000000000002 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000002; }};
		AB0000000000000000000003 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000003; }};
		AB0000000000000000000004 = {{ isa = PBXBuildFile; fileRef = DD0000000000000000000002; settings = {{ ATTRIBUTES = (RemoveHeadersOnCopy, ); }}; }};

		DD0000000000000000000001 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = WidgetHostApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		DD0000000000000000000002 = {{ isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = WidgetExt.appex; sourceTree = BUILT_PRODUCTS_DIR; }};

		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
				AA0000000000000000000001,
				AA0000000000000000000002,
				AA0000000000000000000003,
				AA0000000000000000000004,
				AA0000000000000000000005,
				DD0000000000000000000001,
				DD0000000000000000000002,
			);
			sourceTree = "<group>";
		}};

		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, );
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000002 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000002, );
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000003 = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000003, );
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000004 = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = ( AB0000000000000000000004, );
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		}};

		550000000000000000000001 = {{
			isa = PBXContainerItemProxy;
			containerPortal = 440000000000000000000001;
			proxyType = 1;
			remoteGlobalIDString = 330000000000000000000002;
			remoteInfo = WidgetExt;
		}};
		550000000000000000000002 = {{
			isa = PBXTargetDependency;
			target = 330000000000000000000002;
			targetProxy = 550000000000000000000001;
		}};

		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.0.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = "1,2";
			}};
			name = Debug;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = WidgetHostApp;
				PRODUCT_MODULE_NAME = WidgetHostApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.widgetbg.host";
				INFOPLIST_FILE = "WidgetHostApp/Info.plist";
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
			}};
			name = Debug;
		}};
		110000000000000000000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = WidgetExt;
				PRODUCT_MODULE_NAME = WidgetExt;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.widgetbg.host.widget";
				INFOPLIST_FILE = "WidgetExt/Info.plist";
				SKIP_INSTALL = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks";
				ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = "{accent}";
				ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME = "{wbg}";
{extra_settings}			}};
			name = Debug;
		}};

		220000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000003 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000003, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};

		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, FF0000000000000000000004, );
			buildRules = ();
			dependencies = ( 550000000000000000000002, );
			name = WidgetHostApp;
			productName = WidgetHostApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		}};
		330000000000000000000002 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000003;
			buildPhases = ( FF0000000000000000000002, FF0000000000000000000003, );
			buildRules = ();
			dependencies = ();
			name = WidgetExt;
			productName = WidgetExt;
			productReference = DD0000000000000000000002;
			productType = "com.apple.product-type.app-extension";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, 330000000000000000000002, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#,
        accent = cfg.accent_setting,
        wbg = cfg.widget_bg_setting,
    );
    let proj_dir = repo.join("WidgetHostApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

fn assetutil_summary(car_path: &Path) -> AssetUtilSummary {
    assert!(
        car_path.is_file(),
        "expected compiled Assets.car at {}",
        car_path.display()
    );
    let out = Command::new("/usr/bin/xcrun")
        .args(["assetutil", "--info"])
        .arg(car_path)
        .output()
        .expect("xcrun assetutil must be installed on macOS T1 oracle host");
    assert!(
        out.status.success(),
        "xcrun assetutil --info failed on {}:\nstdout: {}\nstderr: {}",
        car_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("assetutil --info must emit valid JSON");
    let entries = parsed
        .as_array()
        .expect("assetutil --info root must be a JSON array");
    let header = entries
        .first()
        .expect("assetutil --info must contain a header entry at index 0");
    let authoring_tool = header
        .get("Authoring Tool")
        .and_then(|v| v.as_str())
        .expect("assetutil header must include 'Authoring Tool'")
        .to_string();
    let asset_storage_version = header
        .get("AssetStorageVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut color_names: Vec<String> = entries
        .iter()
        .filter(|e| e.get("AssetType").and_then(|v| v.as_str()) == Some("Color"))
        .filter_map(|e| e.get("Name").and_then(|v| v.as_str()).map(String::from))
        .collect();
    color_names.sort();
    color_names.dedup();
    AssetUtilSummary {
        authoring_tool,
        asset_storage_version,
        color_names,
    }
}

fn verify_codesign_strict(bundle: &Path) {
    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle)
        .output()
        .expect("codesign must be installed on macOS T1 oracle host");
    assert!(
        out.status.success(),
        "codesign --verify --deep --strict failed on {}: {}",
        bundle.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn find_generated_asset_symbols_in_cas(cas_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let actool_root = cas_dir.join("actool");
    let Ok(rd) = fs::read_dir(actool_root) else {
        return found;
    };
    for ent in rd.flatten() {
        let sym = ent.path().join("GeneratedAssetSymbols.swift");
        if sym.is_file() {
            found.push(sym);
        }
    }
    found.sort();
    found
}

fn run_widget_build(
    repo: &Path,
    work: &Path,
    cas: &Path,
) -> anyhow::Result<xcloom_direct::direct_macos::MacosDirectBuildResult> {
    let mut opts = MacosDirectBuildOptions::new(repo, work, cas);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("WidgetHostApp".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    build_macos_direct(&opts)
}

#[test]
fn direct_widget_actool_widget_background_color_matches_reference_actool_and_rust_car() {
    let td = tempfile::tempdir().unwrap();

    // Uses BOTH:
    // - `Color.accent` (SwiftUI.Color extension; compiles ONLY when
    //   `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS = YES`), and
    // - `Color(.Colors.widgetBackground)` (namespaced `ColorResource` under `provides-namespace: true`).
    let ext_swift_body = r#"Text("Widget")
                .foregroundStyle(Color.accent)
                .background(Color(.Colors.widgetBackground))"#;

    // 1. Real `actool` path through Direct Engine (`ASSETCATALOG_COMPILER_OPTIMIZATION = space`
    //    delegates catalog compilation directly to Apple `actool`).
    let actool_repo = td.path().join("repo-actool");
    write_widget_assets_fixture(
        &actool_repo,
        &WidgetFixtureOpts {
            asset_optimization: Some("space"),
            widget_bg_setting: "Colors/WidgetBackground",
            accent_setting: "AccentColor",
            generate_asset_symbols: Some("YES"),
            generate_symbol_extensions: Some("YES"),
            widget_body_expr: ext_swift_body,
        },
    );
    let actool_res = run_widget_build(
        &actool_repo,
        &td.path().join("work-actool"),
        &td.path().join("cas-actool"),
    )
    .expect("Direct build with real actool and --widget-background-color must succeed");
    let actool_appex = actool_res.app_path.join("PlugIns/WidgetExt.appex");
    verify_codesign_strict(&actool_res.app_path);
    verify_codesign_strict(&actool_appex);

    let actool_car = assetutil_summary(&actool_appex.join("Assets.car"));
    assert!(
        actool_car.authoring_tool.contains("CoreThemeDefinition")
            && !actool_car.authoring_tool.contains("xcloom-car"),
        "Step 1 must be compiled by real Apple actool, got Authoring Tool {:?} (AssetStorageVersion={:?})",
        actool_car.authoring_tool,
        actool_car.asset_storage_version
    );
    assert_eq!(
        actool_car.color_names,
        vec![
            "AccentColor".to_string(),
            "Colors/WidgetBackground".to_string(),
            "ResetColor".to_string(),
            "v2.0/Bg".to_string(),
        ],
        "real actool Assets.car must contain AccentColor, Colors/WidgetBackground, ResetColor (Theme.Reset), and v2.0/Bg"
    );
    let actool_info = PlistValue::from_file(actool_appex.join("Info.plist"))
        .expect("reading Direct actool widget Info.plist")
        .into_dictionary()
        .expect("widget Info.plist must be a dictionary");

    // 2. Reference invocation of real `/usr/bin/xcrun actool` on the same catalog.
    let ref_out = td.path().join("ref-actool-out");
    let ref_partial_path = td.path().join("ref-partial-info.plist");
    fs::create_dir_all(&ref_out).unwrap();
    let ref_cmd = Command::new("/usr/bin/xcrun")
        .args([
            "actool",
            "--compile",
            &ref_out.display().to_string(),
            "--platform",
            "iphonesimulator",
            "--minimum-deployment-target",
            "17.0",
            "--output-partial-info-plist",
            &ref_partial_path.display().to_string(),
            "--compress-pngs",
            "--enable-on-demand-resources",
            "NO",
            "--development-region",
            "en",
            "--notices",
            "--warnings",
            "--errors",
            "--output-format",
            "human-readable-text",
            "--optimization",
            "space",
            "--target-device",
            "iphone",
            "--target-device",
            "ipad",
            "--accent-color",
            "AccentColor",
            "--widget-background-color",
            "Colors/WidgetBackground",
            &actool_repo
                .join("WidgetExt/Assets.xcassets")
                .display()
                .to_string(),
        ])
        .output()
        .expect("xcrun actool must be installed on macOS T1 oracle host");
    assert!(
        ref_cmd.status.success(),
        "reference xcrun actool failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ref_cmd.stdout),
        String::from_utf8_lossy(&ref_cmd.stderr)
    );
    let ref_car = assetutil_summary(&ref_out.join("Assets.car"));
    assert!(
        ref_car.authoring_tool.contains("CoreThemeDefinition")
            && !ref_car.authoring_tool.contains("xcloom-car"),
        "reference actool Assets.car Authoring Tool unexpected: {:?}",
        ref_car.authoring_tool
    );
    assert_eq!(ref_car.color_names, actool_car.color_names);
    let ref_partial = PlistValue::from_file(&ref_partial_path)
        .expect("reading reference actool partial-info.plist")
        .into_dictionary()
        .expect("reference partial-info.plist must be a dictionary");
    assert_eq!(
        ref_partial.len(),
        2,
        "unexpected reference actool partial-info.plist keys: {ref_partial:?}"
    );
    assert_eq!(
        ref_partial
            .get("NSWidgetBackgroundColorName")
            .and_then(PlistValue::as_string),
        Some("Colors/WidgetBackground")
    );
    assert_eq!(
        ref_partial
            .get("NSAccentColorName")
            .and_then(PlistValue::as_string),
        Some("AccentColor")
    );

    for (key, expected_val) in &ref_partial {
        assert_eq!(
            actool_info.get(key),
            Some(expected_val),
            "Direct real-actool widget Info.plist key {key} must match reference xcrun actool"
        );
    }

    // 3. `rust-car` fast path parity (default optimization; `xcloom-car` compiles `Assets.car`).
    let rust_repo = td.path().join("repo-rust-car");
    write_widget_assets_fixture(
        &rust_repo,
        &WidgetFixtureOpts {
            asset_optimization: None,
            widget_bg_setting: "Colors/WidgetBackground",
            accent_setting: "AccentColor",
            generate_asset_symbols: Some("YES"),
            generate_symbol_extensions: Some("YES"),
            widget_body_expr: ext_swift_body,
        },
    );
    let rust_res = run_widget_build(
        &rust_repo,
        &td.path().join("work-rust-car"),
        &td.path().join("cas-rust-car"),
    )
    .expect("Direct build with rust-car fast path must succeed");
    let rust_appex = rust_res.app_path.join("PlugIns/WidgetExt.appex");
    verify_codesign_strict(&rust_res.app_path);
    verify_codesign_strict(&rust_appex);

    let rust_car = assetutil_summary(&rust_appex.join("Assets.car"));
    assert!(
        rust_car.authoring_tool.starts_with("@(#)PROGRAM:xcloom-car"),
        "Step 3 must be compiled by xcloom-car fast path (check XCLOOM_DIRECT_USE_RUST_CAR is not disabled), got Authoring Tool {:?}",
        rust_car.authoring_tool
    );
    assert_eq!(
        rust_car.color_names, actool_car.color_names,
        "rust-car Assets.car color renditions must match real actool"
    );
    let rust_info = PlistValue::from_file(rust_appex.join("Info.plist"))
        .expect("reading Direct rust-car widget Info.plist")
        .into_dictionary()
        .expect("widget Info.plist must be a dictionary");
    for (key, expected_val) in &ref_partial {
        assert_eq!(
            rust_info.get(key),
            Some(expected_val),
            "Direct rust-car widget Info.plist key {key} must match reference xcrun actool"
        );
    }
}

#[test]
fn direct_actool_asset_symbol_defaults_opt_out_and_namespace_bare_negative() {
    let td = tempfile::tempdir().unwrap();

    // A. Default settings (`GENERATE_ASSET_SYMBOLS` unset -> YES, `EXTENSIONS` unset -> NO)
    //    plus bare `"WidgetBackground"` when the colorset lives under `Colors/` (`provides-namespace: true`).
    //    - `Color(.accent)` compiles (ColorResource generated),
    //    - `GeneratedAssetSymbols.swift` must NOT emit `extension SwiftUI.Color` (extensions=NO),
    //    - `NSWidgetBackgroundColorName` must be OMITTED (matching real `actool`).
    let default_repo = td.path().join("repo-default-syms");
    let default_cas = td.path().join("cas-default-syms");
    write_widget_assets_fixture(
        &default_repo,
        &WidgetFixtureOpts {
            asset_optimization: Some("space"),
            widget_bg_setting: "WidgetBackground",
            accent_setting: "AccentColor",
            generate_asset_symbols: None,
            generate_symbol_extensions: None,
            widget_body_expr: r#"Text("Widget")
                .foregroundStyle(Color(.accent))
                .background(Color(.Colors.widgetBackground))"#,
        },
    );
    let default_res = run_widget_build(
        &default_repo,
        &td.path().join("work-default-syms"),
        &default_cas,
    )
    .expect("default asset symbol settings (ColorResource without extensions) must compile");
    let default_appex = default_res.app_path.join("PlugIns/WidgetExt.appex");
    let default_info = PlistValue::from_file(default_appex.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    assert_eq!(
        default_info
            .get("NSAccentColorName")
            .and_then(PlistValue::as_string),
        Some("AccentColor")
    );
    assert!(
        !default_info.contains_key("NSWidgetBackgroundColorName"),
        "bare WidgetBackground inside provides-namespace:true folder must not emit NSWidgetBackgroundColorName"
    );
    // Confirm real reference `xcrun actool` also omits NSWidgetBackgroundColorName for bare name.
    let ref_bare_out = td.path().join("ref-bare-out");
    let ref_bare_partial = td.path().join("ref-bare-partial.plist");
    fs::create_dir_all(&ref_bare_out).unwrap();
    let ref_bare = Command::new("/usr/bin/xcrun")
        .args([
            "actool",
            "--compile",
            &ref_bare_out.display().to_string(),
            "--platform",
            "iphonesimulator",
            "--minimum-deployment-target",
            "17.0",
            "--output-partial-info-plist",
            &ref_bare_partial.display().to_string(),
            "--target-device",
            "iphone",
            "--widget-background-color",
            "WidgetBackground",
            &default_repo
                .join("WidgetExt/Assets.xcassets")
                .display()
                .to_string(),
        ])
        .output()
        .expect("xcrun actool must be installed");
    assert!(ref_bare.status.success());
    let ref_bare_dict = PlistValue::from_file(&ref_bare_partial)
        .unwrap()
        .into_dictionary()
        .unwrap();
    assert!(
        !ref_bare_dict.contains_key("NSWidgetBackgroundColorName"),
        "reference actool must also omit NSWidgetBackgroundColorName for bare name in namespaced folder"
    );

    let sym_files = find_generated_asset_symbols_in_cas(&default_cas);
    assert_eq!(
        sym_files.len(),
        1,
        "expected one GeneratedAssetSymbols.swift in CAS when GENERATE_ASSET_SYMBOLS defaults to YES"
    );
    let sym_src = fs::read_to_string(&sym_files[0]).unwrap();
    assert!(
        sym_src.contains("extension DeveloperToolsSupport.ColorResource"),
        "ColorResource extension must be emitted when GENERATE_ASSET_SYMBOLS defaults to YES"
    );
    assert!(
        !sym_src.contains("extension SwiftUI.Color"),
        "SwiftUI.Color extension must NOT be emitted when EXTENSIONS defaults to NO:\n{sym_src}"
    );

    // B. `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS = NO` (even with `EXTENSIONS = YES`)
    //    must skip symbol generation completely (zero `GeneratedAssetSymbols.swift` in CAS),
    //    while dotted `v2.0/Bg` (`provides-namespace: true`) still resolves to NSWidgetBackgroundColorName.
    let no_sym_repo = td.path().join("repo-no-syms");
    let no_sym_cas = td.path().join("cas-no-syms");
    write_widget_assets_fixture(
        &no_sym_repo,
        &WidgetFixtureOpts {
            asset_optimization: Some("space"),
            widget_bg_setting: "v2.0/Bg",
            accent_setting: "ResetColor",
            generate_asset_symbols: Some("NO"),
            generate_symbol_extensions: Some("YES"),
            widget_body_expr: r#"Text("Widget No Symbols")"#,
        },
    );
    let no_sym_res = run_widget_build(&no_sym_repo, &td.path().join("work-no-syms"), &no_sym_cas)
        .expect("build with GENERATE_ASSET_SYMBOLS=NO and plain Swift body must succeed");
    assert!(
        find_generated_asset_symbols_in_cas(&no_sym_cas).is_empty(),
        "GENERATE_ASSET_SYMBOLS=NO must not write GeneratedAssetSymbols.swift into CAS even when EXTENSIONS=YES"
    );
    let no_sym_appex = no_sym_res.app_path.join("PlugIns/WidgetExt.appex");
    let no_sym_info = PlistValue::from_file(no_sym_appex.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    assert_eq!(
        no_sym_info
            .get("NSWidgetBackgroundColorName")
            .and_then(PlistValue::as_string),
        Some("v2.0/Bg")
    );
    assert_eq!(
        no_sym_info
            .get("NSAccentColorName")
            .and_then(PlistValue::as_string),
        Some("ResetColor")
    );

    // C. Explicit empty `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS = ""` disables symbol
    //    generation just like real Xcode `xcodebuild`, and `xcloom-car` compiles dotted
    //    `v2.0/Bg` + `Theme.Reset/ResetColor` identically to real `actool`.
    let empty_sym_repo = td.path().join("repo-empty-syms");
    let empty_sym_cas = td.path().join("cas-empty-syms");
    write_widget_assets_fixture(
        &empty_sym_repo,
        &WidgetFixtureOpts {
            asset_optimization: None,
            widget_bg_setting: "v2.0/Bg",
            accent_setting: "ResetColor",
            generate_asset_symbols: Some(""),
            generate_symbol_extensions: Some("YES"),
            widget_body_expr: r#"Text("Widget Empty Symbols")"#,
        },
    );
    let empty_sym_res = run_widget_build(
        &empty_sym_repo,
        &td.path().join("work-empty-syms"),
        &empty_sym_cas,
    )
    .expect("build with GENERATE_ASSET_SYMBOLS=\"\" must succeed");
    assert!(
        find_generated_asset_symbols_in_cas(&empty_sym_cas).is_empty(),
        "explicit empty GENERATE_ASSET_SYMBOLS=\"\" must not write GeneratedAssetSymbols.swift into CAS"
    );
    let empty_sym_appex = empty_sym_res.app_path.join("PlugIns/WidgetExt.appex");
    let empty_sym_car = assetutil_summary(&empty_sym_appex.join("Assets.car"));
    assert!(
        empty_sym_car
            .authoring_tool
            .starts_with("@(#)PROGRAM:xcloom-car"),
        "Part C must run through xcloom-car fast path, got {:?}",
        empty_sym_car.authoring_tool
    );
    assert_eq!(
        empty_sym_car.color_names,
        vec![
            "AccentColor".to_string(),
            "Colors/WidgetBackground".to_string(),
            "ResetColor".to_string(),
            "v2.0/Bg".to_string(),
        ]
    );
    let empty_sym_info = PlistValue::from_file(empty_sym_appex.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    assert_eq!(
        empty_sym_info
            .get("NSWidgetBackgroundColorName")
            .and_then(PlistValue::as_string),
        Some("v2.0/Bg")
    );
    assert_eq!(
        empty_sym_info
            .get("NSAccentColorName")
            .and_then(PlistValue::as_string),
        Some("ResetColor")
    );
}

#[test]
fn real_actool_print_contents_matches_is_asset_set_dir_ext_leaf_classification() {
    let td = tempfile::tempdir().unwrap();
    let xc = td.path().join("LeafAudit.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Drive directly from `xcloom_car`'s canonical extension tables so adding or removing any
    // extension in `xcloom-car` is automatically checked against real `actool --print-contents`.
    // (Use `--print-contents` only; never `--compile` on bare `.iconstackgradient`.)
    let all_asset_exts: Vec<&str> = xcloom_car::SUPPORTED_ASSET_SET_DIR_EXTS
        .iter()
        .chain(xcloom_car::UNSUPPORTED_ASSET_SET_DIR_EXTS.iter())
        .copied()
        .collect();
    let group_folders = [
        "Theme.Reset",
        "Themes.Sunset",
        "v2.0",
        "Foo.zzzunknownset",
        "Old.arimageset",
    ];

    let create_probe_dir = |name: &str| {
        let dir = xc.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        write_color_set(&dir, "InnerColor", "0.100", "0.200", "0.300");
    };

    for ext in &all_asset_exts {
        create_probe_dir(&format!("Leaf_{ext}.{ext}"));
    }
    for group in group_folders {
        create_probe_dir(group);
    }

    let out = Command::new("/usr/bin/xcrun")
        .args(["actool", "--print-contents"])
        .arg(&xc)
        .output()
        .expect("xcrun actool must be installed on macOS T1 oracle host");
    assert!(
        out.status.success(),
        "xcrun actool --print-contents failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let plist = PlistValue::from_reader_xml(out.stdout.as_slice())
        .expect("actool --print-contents must emit valid XML plist");
    let catalog_children = plist
        .as_dictionary()
        .and_then(|d| d.get("com.apple.actool.catalog-contents"))
        .and_then(PlistValue::as_array)
        .and_then(|a| a.first())
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("children"))
        .and_then(PlistValue::as_array)
        .expect("catalog-contents must list top-level children");

    let mut children_by_name = std::collections::BTreeMap::<String, Vec<String>>::new();
    for node in catalog_children {
        let dict = node.as_dictionary().expect("child entry must be a dict");
        let filename = dict
            .get("filename")
            .and_then(PlistValue::as_string)
            .expect("child entry must have filename")
            .to_string();
        let nested: Vec<String> = dict
            .get("children")
            .and_then(PlistValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        c.as_dictionary()
                            .and_then(|cd| cd.get("filename"))
                            .and_then(PlistValue::as_string)
                            .map(String::from)
                    })
                    .collect()
            })
            .unwrap_or_default();
        children_by_name.insert(filename, nested);
    }

    let mut top_level_leaf_count = 0usize;
    for &ext in &all_asset_exts {
        assert!(
            xcloom_car::is_asset_set_dir_ext(ext),
            "is_asset_set_dir_ext must classify .{ext} as true"
        );
        let dir_name = format!("Leaf_{ext}.{ext}");
        // Exception: tvOS `.brandassets` is a container whose children `actool --print-contents`
        // lists, while `actool --app-icon` accepts it directly as an app-icon target.
        if ext == "brandassets" {
            assert!(
                children_by_name.contains_key(&dir_name),
                "actool --print-contents should list tvOS .brandassets container"
            );
            continue;
        }
        match children_by_name.get(&dir_name) {
            Some(nested) => {
                assert!(
                    !nested.iter().any(|c| c == "InnerColor.colorset"),
                    "real actool treats .{ext} as a leaf asset set (must not recurse into InnerColor.colorset), got children={nested:?}"
                );
                top_level_leaf_count += 1;
            }
            None => {
                // Nested Apple asset-set types (e.g. `.arreferenceimage`, `.sticker`,
                // `.stickerframeset`, `.stickerfilmstrip`, `.iconstacklayer`, `.mipmapset`) are
                // recognized by `actool` as non-top-level types and omitted from top-level output
                // without descending into them as plain groups.
            }
        }
    }
    assert_eq!(
        top_level_leaf_count, 26,
        "expected all 26 Xcode 27.2 top-level leaf asset-set extensions (5 supported + 21 unsupported)"
    );

    for group in group_folders {
        let nested = children_by_name
            .get(group)
            .unwrap_or_else(|| panic!("actool --print-contents missing group folder {group}"));
        assert!(
            nested.iter().any(|c| c == "InnerColor.colorset"),
            "real actool treats dotted folder {group} as a group (must recurse into InnerColor.colorset), got children={nested:?}"
        );
        let ext = Path::new(group)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        assert!(
            !xcloom_car::is_asset_set_dir_ext(ext),
            "is_asset_set_dir_ext must NOT classify non-set dotted folder {group} (.{ext}) as a leaf asset set"
        );
    }
}

/// Write a valid solid-color RGBA PNG of `width x height` pixels using uncompressed deflate
/// blocks (zero external dependencies, deterministic, accepted by Apple `actool`).
fn write_solid_rgba_png(path: &Path, width: u32, height: u32, rgba: [u8; 4]) {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in data {
            s1 = (s1 + u32::from(b)) % MOD;
            s2 = (s2 + s1) % MOD;
        }
        (s2 << 16) | s1
    }
    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let crc_start = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let crc = crc32(&out[crc_start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    let mut row = Vec::with_capacity(1 + (width as usize) * 4);
    row.push(0); // filter type None
    for _ in 0..width {
        row.extend_from_slice(&rgba);
    }
    let mut raw = Vec::with_capacity((height as usize) * row.len());
    for _ in 0..height {
        raw.extend_from_slice(&row);
    }

    // Wrap `raw` in a zlib stream of stored (uncompressed) DEFLATE blocks (max 65535 B each).
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut offset = 0usize;
    while offset < raw.len() {
        let chunk_len = (raw.len() - offset).min(65535);
        let is_final = offset + chunk_len == raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    fs::write(path, png).unwrap();
}

fn write_multi_size_app_icon_catalog(catalog: &Path, rgba: [u8; 4]) {
    let icon_dir = catalog.join("AppIcon.appiconset");
    fs::create_dir_all(&icon_dir).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_solid_rgba_png(&icon_dir.join("icon-120.png"), 120, 120, rgba);
    write_solid_rgba_png(&icon_dir.join("icon-180.png"), 180, 180, rgba);
    write_solid_rgba_png(&icon_dir.join("icon-152.png"), 152, 152, rgba);
    write_solid_rgba_png(&icon_dir.join("icon-1024.png"), 1024, 1024, rgba);
    fs::write(
        icon_dir.join("Contents.json"),
        r#"{
  "images": [
    { "filename": "icon-120.png", "idiom": "iphone", "scale": "2x", "size": "60x60" },
    { "filename": "icon-180.png", "idiom": "iphone", "scale": "3x", "size": "60x60" },
    { "filename": "icon-152.png", "idiom": "ipad", "scale": "2x", "size": "76x76" },
    { "filename": "icon-1024.png", "idiom": "ios-marketing", "scale": "1x", "size": "1024x1024" }
  ],
  "info": { "author": "xcode", "version": 1 }
}"#,
    )
    .unwrap();
}

fn loose_app_icon_pngs(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (name.starts_with("AppIcon") && name.ends_with(".png")).then_some(name)
        })
        .collect();
    names.sort();
    names
}

fn run_reference_actool_standalone_icon(
    catalog: &Path,
    out_dir: &Path,
    partial_plist: &Path,
    behavior: &str,
) -> plist::Dictionary {
    fs::create_dir_all(out_dir).unwrap();
    let out = Command::new("/usr/bin/xcrun")
        .args([
            "actool",
            "--compile",
            &out_dir.display().to_string(),
            "--platform",
            "iphonesimulator",
            "--minimum-deployment-target",
            "17.0",
            "--output-partial-info-plist",
            &partial_plist.display().to_string(),
            "--compress-pngs",
            "--enable-on-demand-resources",
            "NO",
            "--development-region",
            "en",
            "--notices",
            "--warnings",
            "--errors",
            "--output-format",
            "human-readable-text",
            "--target-device",
            "iphone",
            "--target-device",
            "ipad",
            "--app-icon",
            "AppIcon",
            "--standalone-icon-behavior",
            behavior,
            &catalog.display().to_string(),
        ])
        .output()
        .expect("xcrun actool must be installed on macOS T1 oracle host");
    assert!(
        out.status.success(),
        "reference actool --standalone-icon-behavior {behavior} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    PlistValue::from_file(partial_plist)
        .expect("reading reference partial-info.plist")
        .into_dictionary()
        .expect("reference partial-info.plist must be a dictionary")
}

fn write_host_and_app_clip_icon_fixture(repo: &Path, host_behavior: &str) {
    fs::create_dir_all(repo.join("IconHostApp")).unwrap();
    fs::create_dir_all(repo.join("IconClip")).unwrap();

    let swift_main = |name: &str| {
        format!(
            r#"import SwiftUI

@main
struct {name}Main: App {{
    var body: some Scene {{
        WindowGroup {{
            Text("{name}")
        }}
    }}
}}
"#
        )
    };
    fs::write(
        repo.join("IconHostApp/AppMain.swift"),
        swift_main("IconHostApp"),
    )
    .unwrap();
    fs::write(repo.join("IconClip/ClipMain.swift"), swift_main("IconClip")).unwrap();

    write_multi_size_app_icon_catalog(
        &repo.join("IconHostApp/Assets.xcassets"),
        [0x1A, 0x73, 0xE8, 0xFF],
    );
    write_multi_size_app_icon_catalog(
        &repo.join("IconClip/Assets.xcassets"),
        [0x34, 0xA8, 0x53, 0xFF],
    );

    let app_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key>
	<string>$(CURRENT_PROJECT_VERSION)</string>
</dict>
</plist>
"#;
    fs::write(repo.join("IconHostApp/Info.plist"), app_plist).unwrap();
    fs::write(repo.join("IconClip/Info.plist"), app_plist).unwrap();

    // Notice IconClip intentionally does NOT set ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR:
    // it relies on the DarwinProductTypes.xcspec App Clip default `none`!
    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA0000000000000000000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "IconHostApp/AppMain.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000002 = {{ isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = "IconHostApp/Assets.xcassets"; sourceTree = "<group>"; }};
		AA0000000000000000000003 = {{ isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "IconHostApp/Info.plist"; sourceTree = "<group>"; }};
		AA0000000000000000000004 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "IconClip/ClipMain.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000005 = {{ isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = "IconClip/Assets.xcassets"; sourceTree = "<group>"; }};
		AA0000000000000000000006 = {{ isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "IconClip/Info.plist"; sourceTree = "<group>"; }};

		AB0000000000000000000001 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000001; }};
		AB0000000000000000000002 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000002; }};
		AB0000000000000000000003 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000004; }};
		AB0000000000000000000004 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000005; }};
		AB0000000000000000000005 = {{ isa = PBXBuildFile; fileRef = DD0000000000000000000002; settings = {{ ATTRIBUTES = (RemoveHeadersOnCopy, ); }}; }};

		DD0000000000000000000001 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = IconHostApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		DD0000000000000000000002 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = IconClip.app; sourceTree = BUILT_PRODUCTS_DIR; }};

		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
				AA0000000000000000000001,
				AA0000000000000000000002,
				AA0000000000000000000003,
				AA0000000000000000000004,
				AA0000000000000000000005,
				AA0000000000000000000006,
				DD0000000000000000000001,
				DD0000000000000000000002,
			);
			sourceTree = "<group>";
		}};

		FF0000000000000000000001 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( AB0000000000000000000001, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF0000000000000000000002 = {{ isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = ( AB0000000000000000000002, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF0000000000000000000003 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( AB0000000000000000000003, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF0000000000000000000004 = {{ isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = ( AB0000000000000000000004, ); runOnlyForDeploymentPostprocessing = 0; }};
		FF0000000000000000000005 = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "$(CONTENTS_FOLDER_PATH)/AppClips";
			dstSubfolderSpec = 16;
			files = ( AB0000000000000000000005, );
			name = "Embed App Clips";
			runOnlyForDeploymentPostprocessing = 0;
		}};

		550000000000000000000001 = {{
			isa = PBXContainerItemProxy;
			containerPortal = 440000000000000000000001;
			proxyType = 1;
			remoteGlobalIDString = 330000000000000000000002;
			remoteInfo = IconClip;
		}};
		550000000000000000000002 = {{
			isa = PBXTargetDependency;
			target = 330000000000000000000002;
			targetProxy = 550000000000000000000001;
		}};

		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.0.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = "1,2";
			}};
			name = Debug;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = IconHostApp;
				PRODUCT_MODULE_NAME = IconHostApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.iconhost";
				INFOPLIST_FILE = "IconHostApp/Info.plist";
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR = {host_behavior};
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
			}};
			name = Debug;
		}};
		110000000000000000000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = IconClip;
				PRODUCT_MODULE_NAME = IconClip;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.iconhost.Clip";
				INFOPLIST_FILE = "IconClip/Info.plist";
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
			}};
			name = Debug;
		}};

		220000000000000000000001 = {{ isa = XCConfigurationList; buildConfigurations = ( 110000000000000000000001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		220000000000000000000002 = {{ isa = XCConfigurationList; buildConfigurations = ( 110000000000000000000002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		220000000000000000000003 = {{ isa = XCConfigurationList; buildConfigurations = ( 110000000000000000000003, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};

		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, FF0000000000000000000002, FF0000000000000000000005, );
			buildRules = ();
			dependencies = ( 550000000000000000000002, );
			name = IconHostApp;
			productName = IconHostApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		}};
		330000000000000000000002 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000003;
			buildPhases = ( FF0000000000000000000003, FF0000000000000000000004, );
			buildRules = ();
			dependencies = ();
			name = IconClip;
			productName = IconClip;
			productReference = DD0000000000000000000002;
			productType = "com.apple.product-type.application.on-demand-install-capable";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, 330000000000000000000002, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );
    let proj_dir = repo.join("IconHostApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn direct_standalone_icon_behavior_all_and_app_clip_none_match_real_actool() {
    let td = tempfile::tempdir().unwrap();
    let shared_cas = td.path().join("cas-shared");

    // 1. HostApp with explicit `ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR = all` (IceCubesApp
    //    pattern) + embedded App Clip relying on `DarwinProductTypes.xcspec` default `none`.
    let repo_all = td.path().join("repo-all");
    write_host_and_app_clip_icon_fixture(&repo_all, "all");
    let mut opts_all =
        MacosDirectBuildOptions::new(&repo_all, td.path().join("work-all"), &shared_cas);
    opts_all.project_kind = LinuxProjectKind::XcodeProj;
    opts_all.platform = ApplePlatform::IosSimulator;
    opts_all.scheme_or_target = Some("IconHostApp".into());
    opts_all.configuration = "Debug".into();
    opts_all.global_cache_dir = None;
    opts_all.code_sign = true;
    let res_all = build_macos_direct(&opts_all).expect(
        "Direct build with standalone-icon-behavior=all + App Clip default=none must succeed",
    );

    let clip_app = res_all.app_path.join("AppClips/IconClip.app");
    assert!(
        clip_app.is_dir(),
        "expected embedded App Clip at {}",
        clip_app.display()
    );
    verify_codesign_strict(&res_all.app_path);
    verify_codesign_strict(&clip_app);

    // Reference `xcrun actool --standalone-icon-behavior all` on HostApp catalog.
    let ref_all_out = td.path().join("ref-all-out");
    let ref_all_partial = run_reference_actool_standalone_icon(
        &repo_all.join("IconHostApp/Assets.xcassets"),
        &ref_all_out,
        &td.path().join("ref-all-partial.plist"),
        "all",
    );
    let host_all_car = assetutil_summary(&res_all.app_path.join("Assets.car"));
    assert!(
        host_all_car.authoring_tool.contains("CoreThemeDefinition")
            && !host_all_car.authoring_tool.contains("xcloom-car"),
        "standalone-icon-behavior=all with AppIcon must delegate to real Apple actool, got {:?}",
        host_all_car.authoring_tool
    );
    let host_all_pngs = loose_app_icon_pngs(&res_all.app_path);
    let ref_all_pngs = loose_app_icon_pngs(&ref_all_out);
    assert_eq!(
        host_all_pngs, ref_all_pngs,
        "HostApp loose AppIcon PNGs must match reference actool --standalone-icon-behavior all"
    );
    assert!(
        host_all_pngs.iter().any(|n| n == "AppIcon60x60@3x.png"),
        "expected AppIcon60x60@3x.png under standalone-icon-behavior=all, got {host_all_pngs:?}"
    );
    let host_all_info = PlistValue::from_file(res_all.app_path.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    for (k, expected) in &ref_all_partial {
        assert_eq!(
            host_all_info.get(k),
            Some(expected),
            "HostApp Info.plist key {k} must match reference actool --standalone-icon-behavior all"
        );
    }

    // Reference `xcrun actool --standalone-icon-behavior none` on App Clip catalog.
    let ref_clip_out = td.path().join("ref-clip-out");
    let ref_clip_partial = run_reference_actool_standalone_icon(
        &repo_all.join("IconClip/Assets.xcassets"),
        &ref_clip_out,
        &td.path().join("ref-clip-partial.plist"),
        "none",
    );
    let clip_car = assetutil_summary(&clip_app.join("Assets.car"));
    assert!(
        clip_car.authoring_tool.contains("CoreThemeDefinition")
            && !clip_car.authoring_tool.contains("xcloom-car"),
        "App Clip default standalone-icon-behavior=none with AppIcon must delegate to real Apple actool, got {:?}",
        clip_car.authoring_tool
    );
    assert_eq!(
        loose_app_icon_pngs(&clip_app),
        loose_app_icon_pngs(&ref_clip_out),
        "App Clip loose AppIcon PNGs must match reference actool --standalone-icon-behavior none"
    );
    assert!(
        loose_app_icon_pngs(&clip_app).is_empty(),
        "App Clip default standalone-icon-behavior=none must emit zero loose AppIcon PNGs"
    );
    let clip_info = PlistValue::from_file(clip_app.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    for (k, expected) in &ref_clip_partial {
        assert_eq!(
            clip_info.get(k),
            Some(expected),
            "App Clip Info.plist key {k} must match reference actool --standalone-icon-behavior none"
        );
    }
    let clip_primary = clip_info
        .get("CFBundleIcons")
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("CFBundlePrimaryIcon"))
        .and_then(PlistValue::as_dictionary)
        .expect("App Clip Info.plist must contain CFBundleIcons.CFBundlePrimaryIcon");
    assert_eq!(
        clip_primary
            .get("CFBundleIconName")
            .and_then(PlistValue::as_string),
        Some("AppIcon")
    );
    assert!(
        !clip_primary.contains_key("CFBundleIconFiles"),
        "App Clip default standalone-icon-behavior=none must omit CFBundleIconFiles: {clip_primary:?}"
    );

    // 2. HostApp switched to explicit `none` while sharing the SAME `shared_cas`: proves CAS key
    //    isolation (no stale `all` cache hit) and explicit `none` parity with reference `actool`.
    let repo_none = td.path().join("repo-none");
    write_host_and_app_clip_icon_fixture(&repo_none, "none");
    let mut opts_none =
        MacosDirectBuildOptions::new(&repo_none, td.path().join("work-none"), &shared_cas);
    opts_none.project_kind = LinuxProjectKind::XcodeProj;
    opts_none.platform = ApplePlatform::IosSimulator;
    opts_none.scheme_or_target = Some("IconHostApp".into());
    opts_none.configuration = "Debug".into();
    opts_none.global_cache_dir = None;
    opts_none.code_sign = true;
    let res_none = build_macos_direct(&opts_none)
        .expect("Direct build with explicit standalone-icon-behavior=none must succeed");
    assert!(
        loose_app_icon_pngs(&res_none.app_path).is_empty(),
        "HostApp with explicit standalone-icon-behavior=none must emit zero loose AppIcon PNGs (check CAS key isolation)"
    );
    let host_none_info = PlistValue::from_file(res_none.app_path.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    let host_none_primary = host_none_info
        .get("CFBundleIcons")
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("CFBundlePrimaryIcon"))
        .and_then(PlistValue::as_dictionary)
        .expect("HostApp Info.plist must contain CFBundleIcons.CFBundlePrimaryIcon");
    assert!(
        !host_none_primary.contains_key("CFBundleIconFiles"),
        "HostApp explicit standalone-icon-behavior=none must omit CFBundleIconFiles: {host_none_primary:?}"
    );
}

fn collect_cas_c_objects(cas_dir: &Path) -> std::collections::BTreeSet<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    for sub in ["perfile-c/objs", "clang"] {
        let dir = cas_dir.join(sub);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("o") {
                out.insert(p);
            }
        }
    }
    out
}

fn otool_load_commands(obj: &Path) -> String {
    let out = Command::new("/usr/bin/otool")
        .args(["-l"])
        .arg(obj)
        .output()
        .expect("otool must be installed on macOS T1 oracle host");
    assert!(
        out.status.success(),
        "otool -l failed on {}: {}",
        obj.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_objc_autolink_fixture(repo: &Path, autolink_setting: &str) {
    fs::create_dir_all(repo.join("AutolinkApp")).unwrap();
    fs::write(
        repo.join("AutolinkApp/AppMain.swift"),
        r#"import SwiftUI

@main
struct AutolinkAppMain: App {
    var body: some Scene {
        WindowGroup {
            Text("Autolink")
        }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("AutolinkApp/Probe.m"),
        r#"@import CoreLocation;

int xcloom_autolink_probe(void) {
    return 42;
}
"#,
    )
    .unwrap();
    let app_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key>
	<string>$(CURRENT_PROJECT_VERSION)</string>
</dict>
</plist>
"#;
    fs::write(repo.join("AutolinkApp/Info.plist"), app_plist).unwrap();

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		AA0000000000000000000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "AutolinkApp/AppMain.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000002 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = "AutolinkApp/Probe.m"; sourceTree = "<group>"; }};
		AA0000000000000000000003 = {{ isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "AutolinkApp/Info.plist"; sourceTree = "<group>"; }};

		AB0000000000000000000001 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000001; }};
		AB0000000000000000000002 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000002; }};

		DD0000000000000000000001 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = AutolinkApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};

		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
				AA0000000000000000000001,
				AA0000000000000000000002,
				AA0000000000000000000003,
				DD0000000000000000000001,
			);
			sourceTree = "<group>";
		}};

		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, AB0000000000000000000002, );
			runOnlyForDeploymentPostprocessing = 0;
		}};

		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.0.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = "1,2";
				CLANG_ENABLE_MODULES = YES;
				CLANG_MODULES_AUTOLINK = {autolink_setting};
			}};
			name = Debug;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = AutolinkApp;
				PRODUCT_MODULE_NAME = AutolinkApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.autolink";
				INFOPLIST_FILE = "AutolinkApp/Info.plist";
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
			}};
			name = Debug;
		}};

		220000000000000000000001 = {{ isa = XCConfigurationList; buildConfigurations = ( 110000000000000000000001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		220000000000000000000002 = {{ isa = XCConfigurationList; buildConfigurations = ( 110000000000000000000002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};

		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, );
			buildRules = ();
			dependencies = ();
			name = AutolinkApp;
			productName = AutolinkApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );
    let proj_dir = repo.join("AutolinkApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn direct_clang_modules_autolink_no_omits_lc_linker_option_matching_clang() {
    let td = tempfile::tempdir().unwrap();
    let shared_cas = td.path().join("cas-autolink");

    // 1. CLANG_MODULES_AUTOLINK = YES -> compiled ObjC object contains LC_LINKER_OPTION CoreLocation.
    let repo_yes = td.path().join("repo-yes");
    write_objc_autolink_fixture(&repo_yes, "YES");
    let mut opts_yes =
        MacosDirectBuildOptions::new(&repo_yes, td.path().join("work-yes"), &shared_cas);
    opts_yes.project_kind = LinuxProjectKind::XcodeProj;
    opts_yes.platform = ApplePlatform::IosSimulator;
    opts_yes.scheme_or_target = Some("AutolinkApp".into());
    opts_yes.configuration = "Debug".into();
    opts_yes.global_cache_dir = None;
    opts_yes.code_sign = true;
    let res_yes = build_macos_direct(&opts_yes)
        .expect("Direct build with CLANG_MODULES_AUTOLINK=YES must succeed");
    verify_codesign_strict(&res_yes.app_path);

    let objs_after_yes = collect_cas_c_objects(&shared_cas);
    assert!(
        !objs_after_yes.is_empty(),
        "expected compiled ObjC object(s) in CAS after YES build"
    );
    for obj_yes in &objs_after_yes {
        let otool_yes = otool_load_commands(obj_yes);
        assert!(
            otool_yes.contains("LC_LINKER_OPTION") && otool_yes.contains("CoreLocation"),
            "CLANG_MODULES_AUTOLINK=YES must emit LC_LINKER_OPTION for CoreLocation in {}:\n{otool_yes}",
            obj_yes.display()
        );
    }

    // 2. CLANG_MODULES_AUTOLINK = NO sharing the SAME CAS -> produces distinct CAS object(s) with
    //    ZERO LC_LINKER_OPTION entries (proving both `-fno-autolink` and CAS key isolation across
    //    both clang and perfile-c cache tiers).
    let repo_no = td.path().join("repo-no");
    write_objc_autolink_fixture(&repo_no, "NO");
    let mut opts_no =
        MacosDirectBuildOptions::new(&repo_no, td.path().join("work-no"), &shared_cas);
    opts_no.project_kind = LinuxProjectKind::XcodeProj;
    opts_no.platform = ApplePlatform::IosSimulator;
    opts_no.scheme_or_target = Some("AutolinkApp".into());
    opts_no.configuration = "Debug".into();
    opts_no.global_cache_dir = None;
    opts_no.code_sign = true;
    let res_no = build_macos_direct(&opts_no)
        .expect("Direct build with CLANG_MODULES_AUTOLINK=NO must succeed");
    verify_codesign_strict(&res_no.app_path);

    let objs_after_no = collect_cas_c_objects(&shared_cas);
    let new_objs: Vec<&PathBuf> = objs_after_no.difference(&objs_after_yes).collect();
    assert_eq!(
        new_objs.len(),
        objs_after_yes.len(),
        "CLANG_MODULES_AUTOLINK=NO must produce fresh CAS object(s) in every C cache tier (no stale YES hit), before={objs_after_yes:?} after={objs_after_no:?}"
    );
    for obj_no in &new_objs {
        let otool_no = otool_load_commands(obj_no);
        assert!(
            !otool_no.contains("LC_LINKER_OPTION"),
            "CLANG_MODULES_AUTOLINK=NO must emit ZERO LC_LINKER_OPTION commands in {}:\n{otool_no}",
            obj_no.display()
        );
    }

    // 3. Cross-check against direct `/usr/bin/xcrun clang -fmodules -fno-autolink` invocation.
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("xcrun --show-sdk-path must succeed");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let ref_obj = td.path().join("ref-probe-no.o");
    let ref_clang = Command::new("/usr/bin/xcrun")
        .args([
            "clang",
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-isysroot",
            &sdk_path,
            "-fmodules",
            "-fno-autolink",
            "-c",
            &repo_no.join("AutolinkApp/Probe.m").display().to_string(),
            "-o",
            &ref_obj.display().to_string(),
        ])
        .output()
        .expect("xcrun clang must be installed");
    assert!(
        ref_clang.status.success(),
        "reference clang failed: {}",
        String::from_utf8_lossy(&ref_clang.stderr)
    );
    let ref_otool = otool_load_commands(&ref_obj);
    assert!(
        !ref_otool.contains("LC_LINKER_OPTION"),
        "reference clang -fmodules -fno-autolink must emit zero LC_LINKER_OPTION:\n{ref_otool}"
    );
}
