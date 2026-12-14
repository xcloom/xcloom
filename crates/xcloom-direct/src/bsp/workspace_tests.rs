use super::*;
use std::os::unix::fs::symlink;
use std::time::Duration;
use xcloom_test_support::{hang_guard, mkfifo};

#[test]
fn detect_xcodeproj_platforms_confines_and_rejects_fifo_pbxproj() {
    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let fifo_proj = src_dir.join("Fifo.xcodeproj");
    fs::create_dir_all(&fifo_proj).unwrap();
    mkfifo(&fifo_proj.join("project.pbxproj"));
    let (fp, sd) = (fifo_proj.clone(), src_dir.clone());
    let fifo_plats = hang_guard(
        Duration::from_secs(30),
        "detect_xcodeproj_platforms_before_parse on FIFO project.pbxproj",
        move || detect_xcodeproj_platforms_before_parse(&fp, &sd, BspTargetPlatform::IosSimulator),
    );
    assert_eq!(fifo_plats, vec![BspTargetPlatform::IosSimulator]);

    // Escaping symlinked `.xcodeproj` containing macOS settings must fall back without reading.
    let ext_proj = outside.join("MacOnly.xcodeproj");
    fs::create_dir_all(&ext_proj).unwrap();
    fs::write(
            ext_proj.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
	objects = {
		CFG = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = macosx; }; };
		CL = { isa = XCConfigurationList; buildConfigurations = ( CFG ); defaultConfigurationName = Debug; };
		T1 = { isa = PBXNativeTarget; name = MacApp; buildConfigurationList = CL; };
		PROJ = { isa = PBXProject; buildConfigurationList = CL; targets = ( T1 ); };
	};
	rootObject = PROJ;
}
"#,
        )
        .unwrap();
    let linked_proj = src_dir.join("Linked.xcodeproj");
    symlink(&ext_proj, &linked_proj).unwrap();
    let esc_plats = detect_xcodeproj_platforms_before_parse(
        &linked_proj,
        &src_dir,
        BspTargetPlatform::IosSimulator,
    );
    assert_eq!(esc_plats, vec![BspTargetPlatform::IosSimulator]);
}

#[test]
fn bsp_live_discovery_excludes_package_root_manifests_and_exclude_paths_for_path_dot_spm() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let pkg = root.join("DotPkg");
    fs::create_dir_all(pkg.join("Sub")).unwrap();
    fs::create_dir_all(pkg.join("Ignored")).unwrap();
    let manifest = r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DotPkg",
    products: [.library(name: "DotPkg", targets: ["DotPkg"])],
    targets: [
        .target(
            name: "DotPkg",
            path: ".",
            exclude: ["Ignored", "Excluded.swift"]
        )
    ]
)
"#;
    fs::write(pkg.join("Package.swift"), manifest).unwrap();
    fs::write(pkg.join("Package@swift-5.9.swift"), manifest).unwrap();
    fs::write(pkg.join("Model.swift"), "public struct Model {}\n").unwrap();
    fs::write(pkg.join("Excluded.swift"), "let excluded = 1\n").unwrap();
    fs::write(pkg.join("Sub/Package.swift"), "public struct SubPkg {}\n").unwrap();
    fs::write(pkg.join("Ignored/Skip.swift"), "let skip = 1\n").unwrap();

    let ws = load_bsp_workspace(&pkg, &td.path().join("work"));
    let target = ws
        .targets
        .iter()
        .find(|t| t.display_name == "DotPkg")
        .expect("DotPkg target");
    let canon_pkg = fs::canonicalize(&pkg).unwrap();
    let rels: Vec<String> = target
        .sources
        .iter()
        .map(|s| {
            let cp = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
            cp.strip_prefix(&canon_pkg)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
            rels,
            vec!["Model.swift", "Sub/Package.swift"],
            "BSP live discovery must not attach root manifests or excluded files/dirs to path: \".\" targets"
        );

    // Also test when `dir != canon_root` (nested package inside a workspace root where
    // `walk_source_dir` recurses into subdirectories!).
    let nested_pkg = root.join("Packages/NestedDot");
    fs::create_dir_all(nested_pkg.join("Sub")).unwrap();
    fs::create_dir_all(nested_pkg.join("Ignored/Deep")).unwrap();
    fs::write(nested_pkg.join("Package.swift"), manifest).unwrap();
    fs::write(nested_pkg.join("Model.swift"), "public struct M {}\n").unwrap();
    fs::write(nested_pkg.join("Excluded.swift"), "let ex = 1\n").unwrap();
    fs::write(nested_pkg.join("Sub/Extra.swift"), "public struct E {}\n").unwrap();
    fs::write(
        nested_pkg.join("Ignored/Deep/NeverInclude.swift"),
        "let nope = 1\n",
    )
    .unwrap();
    let parsed = parse_local_spm_package_manifest(&nested_pkg, &root, None).unwrap();
    let spm_t = parsed.targets.into_iter().next().unwrap();
    let canon_nested = fs::canonicalize(&nested_pkg).unwrap();
    let mut records = vec![BspTargetRecord {
        uri: "file:///nested".into(),
        display_name: spm_t.name,
        module_name: spm_t.module_name,
        base_dir: parsed.root_dir,
        platform: BspTargetPlatform::IosSimulator,
        min_os: "17.0".into(),
        is_app: false,
        is_test: false,
        is_appex: false,
        is_spm: true,
        sources: spm_t.sources,
        generated_sources: Vec::new(),
        source_dirs: vec![canon_nested.clone()],
        exclude_paths: spm_t
            .exclude_paths
            .into_iter()
            .map(|p| fs::canonicalize(&p).unwrap_or(p))
            .collect(),
        header_search_dirs: Vec::new(),
        framework_search_dirs: Vec::new(),
        bridging_header: None,
        build_settings: BTreeMap::new(),
        dep_uris: Vec::new(),
        dep_module_search_dirs: Vec::new(),
        hot_entry: None,
    }];
    let mut watched = BTreeSet::new();
    discover_live_swift_sources_in_target_dirs(&root, &mut records, &mut watched);
    let nested_rels: Vec<String> = records[0]
        .sources
        .iter()
        .map(|s| {
            let cp = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
            cp.strip_prefix(&canon_nested)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        nested_rels,
        vec!["Model.swift", "Sub/Extra.swift"],
        "recursive BSP live discovery on nested path: \".\" package must skip excluded dirs/files"
    );
    assert!(
        !watched.contains(&fs::canonicalize(nested_pkg.join("Ignored")).unwrap()),
        "excluded directory must not be walked or watched"
    );
}
