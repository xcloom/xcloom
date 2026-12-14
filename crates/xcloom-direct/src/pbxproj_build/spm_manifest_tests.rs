use super::extract_spm_target_resource_rels;

#[test]
fn extract_spm_target_resource_rels_parses_process_and_copy_entries() {
    let body = r#"
            name: "ResPkg",
            resources: [
                .process("Resources"),
                .process("Localized/Extra", localization: .default),
                .copy("Fixtures/raw.json"),
            ]
        "#;
    assert_eq!(
        extract_spm_target_resource_rels(body),
        vec![
            ("Resources".to_string(), false),
            ("Localized/Extra".to_string(), false),
            ("Fixtures/raw.json".to_string(), true),
        ]
    );
    assert!(extract_spm_target_resource_rels(r#"name: "NoRes""#).is_empty());
}

#[test]
fn empty_public_headers_path_resolves_to_target_dir() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("EmptyPubHdrPkg");
    let src_dir = pkg.join("Sources").join("CLib");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("clib.h"), "int clib_answer(void);\n").unwrap();
    std::fs::write(
        src_dir.join("clib.c"),
        "#include \"clib.h\"\nint clib_answer(void) { return 42; }\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "EmptyPubHdrPkg",
    products: [.library(name: "CLib", targets: ["CLib"])],
    targets: [
        .target(name: "CLib", path: "Sources/CLib", publicHeadersPath: "")
    ]
)
"#,
    )
    .unwrap();
    let manifest = super::parse_spm_package_manifest_confined(&pkg, td.path(), None, None).unwrap();
    assert_eq!(manifest.targets.len(), 1);
    assert_eq!(
        manifest.targets[0].public_headers_dir.as_deref(),
        Some(src_dir.as_path())
    );
    assert!(manifest.targets[0].header_search_dirs.contains(&src_dir));

    // Out-of-package publicHeadersPath must fail closed even when the resolved header path does
    // not exist on disk.
    std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "EmptyPubHdrPkg",
    products: [.library(name: "CLib", targets: ["CLib"])],
    targets: [
        .target(name: "CLib", path: "Sources/CLib", publicHeadersPath: "../../../../nonexistent-hdr")
    ]
)
"#,
        )
        .unwrap();
    let err = super::parse_spm_package_manifest_confined(&pkg, td.path(), None, None)
        .expect_err("escaping publicHeadersPath must fail closed");
    assert!(
        err.to_string().contains("publicHeadersPath"),
        "expected SwiftPM publicHeadersPath confinement error, got: {err}"
    );
}
