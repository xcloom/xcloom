//! T0 deterministic unit and property tests for `xcloom-merge`.

use proptest::prelude::*;
use std::collections::BTreeSet;
use std::fs;
use tempfile::TempDir;
use xcloom_merge::{
    detect_migration_collisions, detect_migration_collisions_in_memory, deterministic_pbx_id,
    merge_pbxproj_3way, merge_xcstrings_3way, normalize_path, normalize_repo_url, parse_pbxproj,
    parse_sql_migration_prefix, resolve_pbxproj_conflict_sides, serialize_pbxproj,
    verify_pbxproj_integrity, verify_pbxproj_integrity_detailed,
    verify_pbxproj_integrity_differential, ArrayItem, ConflictKind, DictEntry, IntegrityViolation,
    MergeOutcome, MigrationCollision, MigrationFileInput, PbxDocument, PbxGraph, PbxObject,
    PbxValue, SwiftDataVersion, XcstringsConflictKind, XcstringsMergeOutcome,
};

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Minimal valid Xcode `.pbxproj` fixture builder for T0 tests.
struct FixtureBuilder {
    files: Vec<(String, String, String, Option<String>)>, // (file_ref_id, build_file_id, path, compiler_flags)
    file_encodings: Vec<(String, String)>,                // (file_ref_id, encoding)
    debug_settings: Vec<(String, PbxValue)>,
    packages: Vec<(String, String, String, String)>, // (pkg_id, url, prod_dep_id, prod_name)
    extra_target_build_files: Vec<(String, String)>, // (build_file_id, file_ref_id) for second target
}

impl FixtureBuilder {
    fn base() -> Self {
        Self {
            files: vec![
                (
                    "111111111111111111111101".to_string(),
                    "222222222222222222222201".to_string(),
                    "main.swift".to_string(),
                    None,
                ),
                (
                    "111111111111111111111102".to_string(),
                    "222222222222222222222202".to_string(),
                    "Legacy.swift".to_string(),
                    None,
                ),
            ],
            file_encodings: Vec::new(),
            debug_settings: vec![
                (
                    "PRODUCT_NAME".to_string(),
                    PbxValue::String("$(TARGET_NAME)".to_string()),
                ),
                (
                    "SDKROOT".to_string(),
                    PbxValue::String("macosx".to_string()),
                ),
                (
                    "SWIFT_VERSION".to_string(),
                    PbxValue::String("5.0".to_string()),
                ),
            ],
            packages: Vec::new(),
            extra_target_build_files: Vec::new(),
        }
    }

    fn add_file(
        &mut self,
        file_ref_id: &str,
        build_file_id: &str,
        path: &str,
        compiler_flags: Option<&str>,
    ) {
        self.files.push((
            file_ref_id.to_string(),
            build_file_id.to_string(),
            path.to_string(),
            compiler_flags.map(ToOwned::to_owned),
        ));
    }

    fn remove_file_by_path(&mut self, path: &str) {
        self.files.retain(|(_, _, p, _)| p != path);
    }

    fn set_compiler_flags(&mut self, path: &str, flags: &str) {
        for (_, _, p, cf) in &mut self.files {
            if p == path {
                *cf = Some(flags.to_string());
            }
        }
    }

    fn set_file_encoding(&mut self, file_ref_id: &str, encoding: &str) {
        self.file_encodings
            .push((file_ref_id.to_string(), encoding.to_string()));
    }

    fn set_debug_setting(&mut self, key: &str, val: PbxValue) {
        if let Some((_, existing)) = self.debug_settings.iter_mut().find(|(k, _)| k == key) {
            *existing = val;
        } else {
            self.debug_settings.push((key.to_string(), val));
        }
    }

    fn remove_debug_setting(&mut self, key: &str) {
        self.debug_settings.retain(|(k, _)| k != key);
    }

    fn add_package(&mut self, pkg_id: &str, url: &str, prod_dep_id: &str, prod_name: &str) {
        self.packages.push((
            pkg_id.to_string(),
            url.to_string(),
            prod_dep_id.to_string(),
            prod_name.to_string(),
        ));
    }

    fn add_extra_target_build_file(&mut self, bf_id: &str, file_ref_id: &str) {
        self.extra_target_build_files
            .push((bf_id.to_string(), file_ref_id.to_string()));
    }

    fn render(&self) -> String {
        let mut objects: Vec<DictEntry> = Vec::new();

        let mut group_children = Vec::new();
        let mut source_files = Vec::new();

        for (fref_id, bf_id, path, flags) in &self.files {
            group_children.push(ArrayItem::string(fref_id, Some(path.clone())));
            source_files.push(ArrayItem::string(bf_id, Some(format!("{path} in Sources"))));

            let mut fref_fields = vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("lastKnownFileType", "sourcecode.swift"),
                DictEntry::string("path", path),
                DictEntry::string("sourceTree", "<group>"),
            ];
            if let Some((_, enc)) = self.file_encodings.iter().find(|(id, _)| id == fref_id) {
                fref_fields.push(DictEntry::string("fileEncoding", enc));
            }
            objects.push(DictEntry::with_comments(
                fref_id,
                Some(path.clone()),
                PbxValue::Dict(fref_fields),
                None,
            ));

            let mut bf_fields = vec![
                DictEntry::string("isa", "PBXBuildFile"),
                DictEntry::with_comments(
                    "fileRef",
                    None,
                    PbxValue::String(fref_id.clone()),
                    Some(path.clone()),
                ),
            ];
            if let Some(cf) = flags {
                bf_fields.push(DictEntry::new(
                    "settings",
                    PbxValue::Dict(vec![DictEntry::string("COMPILER_FLAGS", cf)]),
                ));
            }
            objects.push(DictEntry::with_comments(
                bf_id,
                Some(format!("{path} in Sources")),
                PbxValue::Dict(bf_fields),
                None,
            ));
        }

        // Product ref
        objects.push(DictEntry::with_comments(
            "333333333333333333333301",
            Some("App".to_string()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("explicitFileType", "compiled.mach-o.executable"),
                DictEntry::string("includeInIndex", "0"),
                DictEntry::string("path", "App"),
                DictEntry::string("sourceTree", "BUILT_PRODUCTS_DIR"),
            ]),
            None,
        ));

        // Groups
        objects.push(DictEntry::with_comments(
            "444444444444444444444401",
            None,
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXGroup"),
                DictEntry::new(
                    "children",
                    PbxValue::Array(vec![
                        ArrayItem::string("444444444444444444444402", Some("App".to_string())),
                        ArrayItem::string("444444444444444444444403", Some("Products".to_string())),
                    ]),
                ),
                DictEntry::string("sourceTree", "<group>"),
            ]),
            None,
        ));
        objects.push(DictEntry::with_comments(
            "444444444444444444444402",
            Some("App".to_string()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXGroup"),
                DictEntry::new("children", PbxValue::Array(group_children)),
                DictEntry::string("path", "App"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
            None,
        ));
        objects.push(DictEntry::with_comments(
            "444444444444444444444403",
            Some("Products".to_string()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXGroup"),
                DictEntry::new(
                    "children",
                    PbxValue::Array(vec![ArrayItem::string(
                        "333333333333333333333301",
                        Some("App".to_string()),
                    )]),
                ),
                DictEntry::string("name", "Products"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
            None,
        ));

        // Build phases
        objects.push(DictEntry::with_comments(
            "555555555555555555555501",
            Some("Sources".to_string()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXSourcesBuildPhase"),
                DictEntry::string("buildActionMask", "2147483647"),
                DictEntry::new("files", PbxValue::Array(source_files)),
                DictEntry::string("runOnlyForDeploymentPostprocessing", "0"),
            ]),
            None,
        ));
        objects.push(DictEntry::with_comments(
            "555555555555555555555502",
            Some("Frameworks".to_string()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFrameworksBuildPhase"),
                DictEntry::string("buildActionMask", "2147483647"),
                DictEntry::new("files", PbxValue::Array(Vec::new())),
                DictEntry::string("runOnlyForDeploymentPostprocessing", "0"),
            ]),
            None,
        ));

        // SwiftPM packages
        let mut pkg_refs = Vec::new();
        let mut prod_deps = Vec::new();
        for (pkg_id, url, dep_id, prod_name) in &self.packages {
            pkg_refs.push(ArrayItem::string(pkg_id, None));
            prod_deps.push(ArrayItem::string(dep_id, Some(prod_name.clone())));
            objects.push(DictEntry::new(
                pkg_id,
                PbxValue::Dict(vec![
                    DictEntry::string("isa", "XCRemoteSwiftPackageReference"),
                    DictEntry::string("repositoryURL", url),
                    DictEntry::new(
                        "requirement",
                        PbxValue::Dict(vec![
                            DictEntry::string("kind", "upToNextMajorVersion"),
                            DictEntry::string("minimumVersion", "1.0.0"),
                        ]),
                    ),
                ]),
            ));
            objects.push(DictEntry::new(
                dep_id,
                PbxValue::Dict(vec![
                    DictEntry::string("isa", "XCSwiftPackageProductDependency"),
                    DictEntry::string("package", pkg_id),
                    DictEntry::string("productName", prod_name),
                ]),
            ));
        }

        // Build configs & lists
        let debug_entries: Vec<DictEntry> = self
            .debug_settings
            .iter()
            .map(|(k, v)| DictEntry::new(k, v.clone()))
            .collect();
        objects.push(DictEntry::new(
            "666666666666666666666601",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "XCBuildConfiguration"),
                DictEntry::new("buildSettings", PbxValue::Dict(Vec::new())),
                DictEntry::string("name", "Debug"),
            ]),
        ));
        objects.push(DictEntry::new(
            "666666666666666666666602",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "XCConfigurationList"),
                DictEntry::new(
                    "buildConfigurations",
                    PbxValue::Array(vec![ArrayItem::string(
                        "666666666666666666666601",
                        Some("Debug".to_string()),
                    )]),
                ),
                DictEntry::string("defaultConfigurationIsVisible", "0"),
                DictEntry::string("defaultConfigurationName", "Debug"),
            ]),
        ));
        objects.push(DictEntry::new(
            "666666666666666666666603",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "XCBuildConfiguration"),
                DictEntry::new("buildSettings", PbxValue::Dict(debug_entries)),
                DictEntry::string("name", "Debug"),
            ]),
        ));
        objects.push(DictEntry::new(
            "666666666666666666666604",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "XCConfigurationList"),
                DictEntry::new(
                    "buildConfigurations",
                    PbxValue::Array(vec![ArrayItem::string(
                        "666666666666666666666603",
                        Some("Debug".to_string()),
                    )]),
                ),
                DictEntry::string("defaultConfigurationIsVisible", "0"),
                DictEntry::string("defaultConfigurationName", "Debug"),
            ]),
        ));

        // Primary target
        let mut target_fields = vec![
            DictEntry::string("isa", "PBXNativeTarget"),
            DictEntry::string("buildConfigurationList", "666666666666666666666604"),
            DictEntry::new(
                "buildPhases",
                PbxValue::Array(vec![
                    ArrayItem::string("555555555555555555555501", Some("Sources".to_string())),
                    ArrayItem::string("555555555555555555555502", Some("Frameworks".to_string())),
                ]),
            ),
            DictEntry::new("buildRules", PbxValue::Array(Vec::new())),
            DictEntry::new("dependencies", PbxValue::Array(Vec::new())),
            DictEntry::string("name", "App"),
            DictEntry::string("productName", "App"),
            DictEntry::string("productReference", "333333333333333333333301"),
            DictEntry::string("productType", "com.apple.product-type.tool"),
        ];
        if !prod_deps.is_empty() {
            target_fields.push(DictEntry::new(
                "packageProductDependencies",
                PbxValue::Array(prod_deps),
            ));
        }
        objects.push(DictEntry::new(
            "777777777777777777777701",
            PbxValue::Dict(target_fields),
        ));

        let mut targets = vec![ArrayItem::string(
            "777777777777777777777701",
            Some("App".to_string()),
        )];

        // Optional second target (used to test delete-vs-reference)
        if !self.extra_target_build_files.is_empty() {
            let mut extra_files = Vec::new();
            for (bf_id, fref_id) in &self.extra_target_build_files {
                extra_files.push(ArrayItem::string(bf_id, None));
                objects.push(DictEntry::new(
                    bf_id,
                    PbxValue::Dict(vec![
                        DictEntry::string("isa", "PBXBuildFile"),
                        DictEntry::string("fileRef", fref_id),
                    ]),
                ));
            }
            objects.push(DictEntry::new(
                "555555555555555555555599",
                PbxValue::Dict(vec![
                    DictEntry::string("isa", "PBXSourcesBuildPhase"),
                    DictEntry::string("buildActionMask", "2147483647"),
                    DictEntry::new("files", PbxValue::Array(extra_files)),
                    DictEntry::string("runOnlyForDeploymentPostprocessing", "0"),
                ]),
            ));
            objects.push(DictEntry::new(
                "666666666666666666666698",
                PbxValue::Dict(vec![
                    DictEntry::string("isa", "XCBuildConfiguration"),
                    DictEntry::new("buildSettings", PbxValue::Dict(Vec::new())),
                    DictEntry::string("name", "Debug"),
                ]),
            ));
            objects.push(DictEntry::new(
                "666666666666666666666699",
                PbxValue::Dict(vec![
                    DictEntry::string("isa", "XCConfigurationList"),
                    DictEntry::new(
                        "buildConfigurations",
                        PbxValue::Array(vec![ArrayItem::string(
                            "666666666666666666666698",
                            Some("Debug".to_string()),
                        )]),
                    ),
                    DictEntry::string("defaultConfigurationIsVisible", "0"),
                    DictEntry::string("defaultConfigurationName", "Debug"),
                ]),
            ));
            objects.push(DictEntry::new(
                "777777777777777777777702",
                PbxValue::Dict(vec![
                    DictEntry::string("isa", "PBXNativeTarget"),
                    DictEntry::string("buildConfigurationList", "666666666666666666666699"),
                    DictEntry::new(
                        "buildPhases",
                        PbxValue::Array(vec![ArrayItem::string(
                            "555555555555555555555599",
                            Some("Sources".to_string()),
                        )]),
                    ),
                    DictEntry::string("name", "AppHelper"),
                    DictEntry::string("productName", "AppHelper"),
                    DictEntry::string("productType", "com.apple.product-type.tool"),
                ]),
            ));
            targets.push(ArrayItem::string(
                "777777777777777777777702",
                Some("AppHelper".to_string()),
            ));
        }

        // PBXProject
        let mut proj_fields = vec![
            DictEntry::string("isa", "PBXProject"),
            DictEntry::string("buildConfigurationList", "666666666666666666666602"),
            DictEntry::string("compatibilityVersion", "Xcode 15.0"),
            DictEntry::string("developmentRegion", "en"),
            DictEntry::string("mainGroup", "444444444444444444444401"),
            DictEntry::string("productRefGroup", "444444444444444444444403"),
            DictEntry::new("targets", PbxValue::Array(targets)),
        ];
        if !pkg_refs.is_empty() {
            proj_fields.push(DictEntry::new(
                "packageReferences",
                PbxValue::Array(pkg_refs),
            ));
        }
        objects.push(DictEntry::new(
            "999999999999999999999901",
            PbxValue::Dict(proj_fields),
        ));

        let doc = PbxDocument::new(vec![
            DictEntry::string("archiveVersion", "1"),
            DictEntry::new("classes", PbxValue::Dict(Vec::new())),
            DictEntry::string("objectVersion", "56"),
            DictEntry::new("objects", PbxValue::Dict(objects)),
            DictEntry::with_comments(
                "rootObject",
                None,
                PbxValue::String("999999999999999999999901".to_string()),
                Some("Project object".to_string()),
            ),
        ]);
        serialize_pbxproj(&doc)
    }
}

// ---------------------------------------------------------------------------
// 1. Typed Graph Layer & OpenStep Lexer/Parser Tests
// ---------------------------------------------------------------------------

#[test]
fn typed_graph_covers_all_14_core_xcode_object_types() {
    let raw = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		A00000000000000000000001 /* Project object */ = {
			isa = PBXProject;
			buildConfigurationList = A00000000000000000000010;
			compatibilityVersion = "Xcode 15.0";
			developmentRegion = en;
			knownRegions = (en, Base, );
			mainGroup = A00000000000000000000004;
			packageReferences = (A00000000000000000000012, );
			productRefGroup = A00000000000000000000004;
			targets = (A00000000000000000000002, A00000000000000000000003, );
		};
		A00000000000000000000002 /* App */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = A00000000000000000000010;
			buildPhases = (A00000000000000000000007, A00000000000000000000008, A00000000000000000000009, );
			name = App;
			packageProductDependencies = (A00000000000000000000013, );
			productName = App;
			productReference = A00000000000000000000006;
			productType = "com.apple.product-type.application";
		};
		A00000000000000000000003 /* All */ = {
			isa = PBXAggregateTarget;
			buildConfigurationList = A00000000000000000000010;
			buildPhases = ();
			name = All;
			productName = All;
		};
		A00000000000000000000004 = {
			isa = PBXGroup;
			children = (A00000000000000000000005, A00000000000000000000006, );
			sourceTree = "<group>";
		};
		A00000000000000000000005 /* Localizable.strings */ = {
			isa = PBXVariantGroup;
			children = ();
			name = Localizable.strings;
			sourceTree = "<group>";
		};
		A00000000000000000000006 /* main.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "main.swift"; sourceTree = "<group>"; };
		A0000000000000000000000A /* main.swift in Sources */ = {isa = PBXBuildFile; fileRef = A00000000000000000000006 /* main.swift */; };
		A00000000000000000000007 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (A0000000000000000000000A, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		A00000000000000000000008 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			runOnlyForDeploymentPostprocessing = 0;
		};
		A00000000000000000000009 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			runOnlyForDeploymentPostprocessing = 0;
		};
		A00000000000000000000010 = {
			isa = XCConfigurationList;
			buildConfigurations = (A00000000000000000000011, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		A00000000000000000000011 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				SWIFT_VERSION = 5.0;
				UNESCAPED_NOTE = "line1\nline2\t\"quoted\" \\U4E2D\\U6587";
			};
			name = Debug;
		};
		A00000000000000000000012 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/apple/swift-algorithms.git";
			requirement = {
				kind = upToNextMajorVersion;
				minimumVersion = 1.2.0;
			};
		};
		A00000000000000000000013 = {
			isa = XCSwiftPackageProductDependency;
			package = A00000000000000000000012;
			productName = Algorithms;
		};
	};
	rootObject = A00000000000000000000001 /* Project object */;
}
"#;

    let doc = parse_pbxproj(raw).expect("valid pbxproj must parse");
    verify_pbxproj_integrity(&doc).expect("graph integrity must hold");

    let graph = PbxGraph::from_document(&doc).expect("graph construction must succeed");
    assert!(graph.project().is_some());
    assert_eq!(graph.native_targets().len(), 1);
    assert_eq!(graph.aggregate_targets().len(), 1);
    assert!(graph.group("A00000000000000000000004").is_some());
    assert!(graph.variant_group("A00000000000000000000005").is_some());
    assert!(graph.file_reference("A00000000000000000000006").is_some());
    assert!(graph.build_file("A0000000000000000000000A").is_some());
    assert!(matches!(
        graph.objects.get("A00000000000000000000007"),
        Some(PbxObject::SourcesBuildPhase(_))
    ));
    assert!(matches!(
        graph.objects.get("A00000000000000000000008"),
        Some(PbxObject::ResourcesBuildPhase(_))
    ));
    assert!(matches!(
        graph.objects.get("A00000000000000000000009"),
        Some(PbxObject::FrameworksBuildPhase(_))
    ));
    assert!(graph
        .configuration_list("A00000000000000000000010")
        .is_some());
    assert!(graph
        .build_configuration("A00000000000000000000011")
        .is_some());
    assert!(graph
        .remote_package_reference("A00000000000000000000012")
        .is_some());
    assert!(graph
        .package_product_dependency("A00000000000000000000013")
        .is_some());

    // Round-trip serialize -> parse structural equivalence
    let serialized = serialize_pbxproj(&doc);
    let reparsed = parse_pbxproj(&serialized).expect("re-parse must succeed");
    assert!(doc.structurally_eq(&reparsed));

    // Plist interop round-trip
    let plist_val = doc.to_plist_value();
    let from_plist = PbxValue::from_plist_value(&plist_val).expect("plist conversion must succeed");
    assert!(PbxValue::Dict(doc.root.clone()).structurally_eq(&from_plist));
}

#[test]
fn unicode_surrogate_and_octal_escapes_roundtrip() {
    let raw = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		000000000000000000000001 = {
			isa = PBXProject;
			emoji = "\UD83D\UDE80";
			cjk = "\U4E2D\U6587";
			octal = "\101\102";
			raw_data = <dead beef 0102>;
			slash_star = "foo/*bar*/baz//qux";
		};
	};
	rootObject = 000000000000000000000001;
}
"#;
    let doc = parse_pbxproj(raw).expect("parse must handle escapes and data literals");
    let obj = doc.object_value("000000000000000000000001").unwrap();
    assert_eq!(obj.get_str("emoji"), Some("🚀"));
    assert_eq!(obj.get_str("cjk"), Some("中文"));
    assert_eq!(obj.get_str("octal"), Some("AB"));
    assert_eq!(
        obj.get("raw_data").and_then(PbxValue::as_data),
        Some(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02][..])
    );
    assert_eq!(obj.get_str("slash_star"), Some("foo/*bar*/baz//qux"));

    let out = serialize_pbxproj(&doc);
    let reparsed = parse_pbxproj(&out).expect("serialized output must re-parse");
    assert!(doc.structurally_eq(&reparsed));
}

#[test]
fn openstep_lexer_matches_plutil_for_escapes_octal_and_unquoted_urls() {
    let raw = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		000000000000000000000001 = {
			isa = PBXProject;
			// line comment inside dict
			lower_u = "\u0041\ufoo";
			short_u = "\U41\U9z\U00410";
			octal_nextstep = "\101\200\240\300\501";
			unquoted_url = https://example.com/org/repo.git;
			unquoted_slashes = foo//bar;
			'single quoted key' = 'it\'s ok';
		};
	};
	rootObject = 000000000000000000000001;
}
"#;
    let doc = parse_pbxproj(raw).expect("OpenStep edge cases must parse like plutil");
    let obj = doc.object_value("000000000000000000000001").unwrap();
    assert_eq!(obj.get_str("lower_u"), Some("u0041ufoo"));
    assert_eq!(obj.get_str("short_u"), Some("A\tzA0"));
    assert_eq!(
        obj.get_str("octal_nextstep"),
        Some("A\u{00A0}\u{00A9}\u{00B9}A")
    );
    assert_eq!(
        obj.get_str("unquoted_url"),
        Some("https://example.com/org/repo.git")
    );
    assert_eq!(obj.get_str("unquoted_slashes"), Some("foo//bar"));
    assert_eq!(obj.get_str("single quoted key"), Some("it's ok"));

    let serialized = serialize_pbxproj(&doc);
    assert!(
        serialized.contains("\"https://example.com/org/repo.git\""),
        "serializer must quote strings containing `//`"
    );
    let reparsed = parse_pbxproj(&serialized).expect("re-parse serialized output");
    assert!(doc.structurally_eq(&reparsed));

    // Vertical tab whitespace accepted; mid-byte whitespace inside `<a b>` data literal rejected
    // (matching Apple `plutil`).
    assert!(parse_pbxproj("{\x0bk = v;}").is_ok());
    assert!(parse_pbxproj("{ k = <a b>; }").is_err());
}

#[test]
fn preexisting_dangling_refs_in_ref_lists_and_target_attributes_merge_cleanly() {
    let render = |extra_objs: &str, group_children: &str, phase_files: &str, ta_extra: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		111111111111111111111101 = {{isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; }};
		222222222222222222222201 = {{isa = PBXBuildFile; fileRef = 111111111111111111111101; }};
{extra_objs}		333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = "<group>"; }};
		444444444444444444444402 = {{isa = PBXGroup; children = ({group_children}); path = App; sourceTree = "<group>"; }};
		555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = ({phase_files}); }};
		666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};
		777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};
		999999999999999999999901 = {{
			isa = PBXProject;
			attributes = {{
				TargetAttributes = {{
					888888888888888888888801 = {{ CreatedOnToolsVersion = 15.0; }};
{ta_extra}				}};
			}};
			buildConfigurationList = 777777777777777777777701;
			mainGroup = 444444444444444444444401;
			targets = (888888888888888888888801,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    // Base has pre-existing dangling IDs in children, files, and TargetAttributes.
    let base = render(
        "",
        "111111111111111111111101, DEAD00000000000000000001,",
        "222222222222222222222201, DEAD00000000000000000002,",
        "\t\t\t\t\tDEAD00000000000000000003 = { CreatedOnToolsVersion = 14.0; };\n",
    );
    let ours = render(
        "\t\tAA1111111111111111111101 = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\tAA2222222222222222222201 = {isa = PBXBuildFile; fileRef = AA1111111111111111111101; };\n",
        "111111111111111111111101, AA1111111111111111111101,",
        "222222222222222222222201, AA2222222222222222222201,",
        "",
    );
    let theirs = render(
        "\t\tBB1111111111111111111101 = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\tBB2222222222222222222201 = {isa = PBXBuildFile; fileRef = BB1111111111111111111101; };\n",
        "111111111111111111111101, BB1111111111111111111101,",
        "222222222222222222222201, BB2222222222222222222201,",
        "\t\t\t\t\tDEAD00000000000000000003 = { CreatedOnToolsVersion = 14.0; };\n",
    );

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).expect("merge AB");
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).expect("merge BA");
    assert_eq!(ab, ba, "dangling-ref cleanup merge must be commutative");
    let res = ab
        .into_clean()
        .expect("pre-existing dangling ref must not downgrade RefList to scalar conflict");
    verify_pbxproj_integrity(&res.document).expect("cleaned merged graph must pass integrity");
    assert!(res.content.contains("Alpha.swift") && res.content.contains("Beta.swift"));
    assert!(!res.content.contains("DEAD00000000000000000001"));
    assert!(!res.content.contains("DEAD00000000000000000002"));
    assert!(!res.content.contains("DEAD00000000000000000003"));
}

#[test]
fn anchor_based_scalar_array_merges_sorted_insertions_and_protects_paired_flags() {
    let render = |exceptions: &str, ldflags: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 77;
	objects = {{
		333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (444444444444444444444409, 333333333333333333333301,); sourceTree = "<group>"; }};
		444444444444444444444409 = {{isa = PBXFileSystemSynchronizedRootGroup; exceptions = (EE0000000000000000000001,); path = AppSources; sourceTree = "<group>"; }};
		555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};
		666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ OTHER_LDFLAGS = ({ldflags}); SWIFT_VERSION = 6.0; }}; name = Debug; }};
		777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (444444444444444444444409,); name = App; productName = App; productReference = 333333333333333333333301; }};
		999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};
		EE0000000000000000000001 = {{isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = ({exceptions}); target = 888888888888888888888801; }};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    // Case 1: ours removes one base item while theirs prepends sorted items before surviving anchor.
    let base = render(
        "\"App-iOSTests/Info.plist\", \"AppTests/Info.plist\",",
        "\"$(inherited)\",",
    );
    let ours = render(
        "\"App-iOSTests/Info.plist\",",
        "\"$(inherited)\", \"-ObjC\",",
    );
    let theirs = render(
        "\"App-iOSTests\", \"App-iOSTests/ExtraTests.swift\", \"App-iOSTests/Info.plist\", \"AppTests/Info.plist\",",
        "\"$(inherited)\", \"-all_load\",",
    );

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).expect("merge AB");
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).expect("merge BA");
    assert_eq!(ab, ba, "scalar array merge must be commutative");
    let clean = ab
        .into_clean()
        .expect("sorted middle insertions + disjoint deletion must merge cleanly");
    verify_pbxproj_integrity(&clean.document).expect("integrity must hold");
    let exc = clean
        .document
        .object_value("EE0000000000000000000001")
        .unwrap();
    assert_eq!(
        exc.get_string_list("membershipExceptions"),
        vec![
            "App-iOSTests",
            "App-iOSTests/ExtraTests.swift",
            "App-iOSTests/Info.plist",
        ]
    );
    let cfg = clean
        .document
        .object_value("666666666666666666666601")
        .unwrap()
        .get("buildSettings")
        .unwrap();
    assert_eq!(
        cfg.get_string_list("OTHER_LDFLAGS"),
        vec!["$(inherited)", "-ObjC", "-all_load"]
    );

    // Case 2: duplicate paired flags (`-framework A -framework B`) MUST conflict rather than deduplicating `-framework`.
    let dup_ours = render(
        "\"App-iOSTests/Info.plist\", \"AppTests/Info.plist\",",
        "\"$(inherited)\", \"-framework\", \"UIKit\", \"-framework\", \"CoreGraphics\",",
    );
    let dup_theirs = render(
        "\"App-iOSTests/Info.plist\", \"AppTests/Info.plist\",",
        "\"$(inherited)\", \"-framework\", \"Metal\", \"-framework\", \"Foundation\",",
    );
    let dup_outcome = merge_pbxproj_3way(&base, &dup_ours, &dup_theirs).expect("dup merge");
    assert!(
        dup_outcome.is_conflict(),
        "duplicate paired flags in OTHER_LDFLAGS must conflict safely instead of collapsing `-framework`"
    );
}

#[test]
fn moved_group_renamed_target_and_shared_raw_id_orphan_merge_cleanly() {
    // 1. Moved PBXGroup (`Coordinators` moved from `App` to `Shared` keeping same 24-hex IDs)
    //    while theirs adds `Item.swift` inside `Coordinators` to target `AppHelper`.
    let move_render = |app_children: &str,
                       shared_children: &str,
                       helper_bf: &str,
                       helper_files: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		111111111111111111111101 = {{isa = PBXFileReference; path = Item.swift; sourceTree = "<group>"; }};
		222222222222222222222201 = {{isa = PBXBuildFile; fileRef = 111111111111111111111101; }};
{helper_bf}		333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		333333333333333333333302 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = AppHelper; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (444444444444444444444402, 444444444444444444444403, 333333333333333333333301, 333333333333333333333302,); sourceTree = "<group>"; }};
		444444444444444444444402 = {{isa = PBXGroup; children = ({app_children}); path = App; sourceTree = "<group>"; }};
		444444444444444444444403 = {{isa = PBXGroup; children = ({shared_children}); path = Shared; sourceTree = "<group>"; }};
		444444444444444444444404 = {{isa = PBXGroup; children = (111111111111111111111101,); path = Coordinators; sourceTree = "<group>"; }};
		555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); }};
		555555555555555555555502 = {{isa = PBXSourcesBuildPhase; files = ({helper_files}); }};
		666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};
		777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};
		888888888888888888888802 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555502,); name = AppHelper; productName = AppHelper; productReference = 333333333333333333333302; }};
		999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801, 888888888888888888888802,); }};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };
    let m_base = move_render("444444444444444444444404,", "", "", "");
    let m_ours = move_render("", "444444444444444444444404,", "", "");
    let m_theirs = move_render(
        "444444444444444444444404,",
        "",
        "\t\t222222222222222222222299 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };\n",
        "222222222222222222222299,",
    );
    let move_ab = merge_pbxproj_3way(&m_base, &m_ours, &m_theirs).expect("move AB");
    let move_ba = merge_pbxproj_3way(&m_base, &m_theirs, &m_ours).expect("move BA");
    assert_eq!(move_ab, move_ba);
    let move_res = move_ab.into_clean().expect(
        "moving a base PBXGroup while other branch adds a target buildFile must merge cleanly",
    );
    verify_pbxproj_integrity(&move_res.document).expect("moved-group graph integrity");
    let move_graph = PbxGraph::from_document(&move_res.document).unwrap();
    assert!(move_graph
        .group("444444444444444444444403")
        .unwrap()
        .children
        .contains(&"444444444444444444444404".to_string()));
    assert!(move_graph.build_file("222222222222222222222299").is_some());

    // 2. Renamed PBXNativeTarget (`Staging` -> `Alpha` keeping same 24-hex ID) while ours deletes
    //    `OldView.swift` cleanly from the project and target build phases.
    let ren_render = |target_name: &str, keep_old: bool| {
        let old_objs = if keep_old {
            "\t\t111111111111111111111102 = {isa = PBXFileReference; path = OldView.swift; sourceTree = \"<group>\"; };\n\t\t222222222222222222222202 = {isa = PBXBuildFile; fileRef = 111111111111111111111102; };\n"
        } else {
            ""
        };
        let old_child = if keep_old {
            "111111111111111111111102, "
        } else {
            ""
        };
        let old_bf = if keep_old {
            "222222222222222222222202, "
        } else {
            ""
        };
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		111111111111111111111101 = {{isa = PBXFileReference; path = Main.swift; sourceTree = "<group>"; }};
		222222222222222222222201 = {{isa = PBXBuildFile; fileRef = 111111111111111111111101; }};
{old_objs}		333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (111111111111111111111101, {old_child}333333333333333333333301,); sourceTree = "<group>"; }};
		555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (222222222222222222222201, {old_bf}); }};
		666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};
		777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = {target_name}; productName = {target_name}; productReference = 333333333333333333333301; }};
		999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };
    let r_base = ren_render("Staging", true);
    let r_ours = ren_render("Staging", false);
    let r_theirs = ren_render("Alpha", true);
    let ren_ab = merge_pbxproj_3way(&r_base, &r_ours, &r_theirs).expect("rename AB");
    let ren_ba = merge_pbxproj_3way(&r_base, &r_theirs, &r_ours).expect("rename BA");
    assert_eq!(ren_ab, ren_ba);
    let ren_res = ren_ab.into_clean().expect(
        "renaming a base target while other branch deletes a source file must merge cleanly",
    );
    verify_pbxproj_integrity(&ren_res.document).expect("renamed-target graph integrity");
    assert!(!ren_res.content.contains("OldView.swift"));
    assert_eq!(
        ren_res
            .document
            .object_value("888888888888888888888801")
            .unwrap()
            .get_str("name"),
        Some("Alpha")
    );

    // 3. Shared new 24-hex ID present on both branches (attached to group/phase on ours, orphan
    //    on theirs) MUST unify to one reachable object with exact original ID and 0 integrity errors.
    let shared_base = FixtureBuilder::base().render();
    let mut shared_ours_b = FixtureBuilder::base();
    shared_ours_b.add_file(
        "AA9900000000000000000001",
        "AA9900000000000000000002",
        "CherryPicked.swift",
        None,
    );
    let shared_ours = shared_ours_b.render();

    // Theirs has the exact same 24-hex IDs in `objects`, not yet attached to group or build phase.
    let mut theirs_doc = parse_pbxproj(&shared_base).unwrap();
    {
        let objs = theirs_doc.objects_mut().unwrap();
        objs.push(DictEntry::new(
            "AA9900000000000000000001",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("lastKnownFileType", "sourcecode.swift"),
                DictEntry::string("path", "CherryPicked.swift"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
        ));
        objs.push(DictEntry::new(
            "AA9900000000000000000002",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXBuildFile"),
                DictEntry::string("fileRef", "AA9900000000000000000001"),
            ]),
        ));
    }
    let shared_theirs = serialize_pbxproj(&theirs_doc);

    let sh_ab = merge_pbxproj_3way(&shared_base, &shared_ours, &shared_theirs).expect("shared AB");
    let sh_ba = merge_pbxproj_3way(&shared_base, &shared_theirs, &shared_ours).expect("shared BA");
    assert_eq!(sh_ab, sh_ba);
    let sh_res = sh_ab
        .into_clean()
        .expect("shared new raw ID attached on one side and orphan on other must unify cleanly");
    verify_pbxproj_integrity(&sh_res.document)
        .expect("unified shared raw ID must leave zero unreachable objects");
    assert!(sh_res.document.object("AA9900000000000000000001").is_some());
    assert!(sh_res.document.object("AA9900000000000000000002").is_some());
    let fref_count = sh_res
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("path") == Some("CherryPicked.swift"))
        .count();
    assert_eq!(fref_count, 1, "shared raw ID must never duplicate");

    // 4. Two genuinely distinct new files that collide on the exact same hand-crafted 24-hex ID
    //    across branches MUST stay distinct (not conflated into DuplicateAddDivergence) and merge
    //    cleanly with collision-free deterministic IDs.
    let mut col_ours_b = FixtureBuilder::base();
    col_ours_b.add_file(
        "E8D15C1126101A00005CE111",
        "E8D15C1226101A00005CE112",
        "DiscoverCoordinator.swift",
        None,
    );
    let mut col_theirs_b = FixtureBuilder::base();
    col_theirs_b.add_file(
        "E8D15C1126101A00005CE111",
        "E8D15C1226101A00005CE112",
        "ShareCoordinator.swift",
        None,
    );
    let col_ab = merge_pbxproj_3way(&shared_base, &col_ours_b.render(), &col_theirs_b.render())
        .expect("colliding new ID AB");
    let col_ba = merge_pbxproj_3way(&shared_base, &col_theirs_b.render(), &col_ours_b.render())
        .expect("colliding new ID BA");
    assert_eq!(col_ab, col_ba);
    let col_res = col_ab
        .into_clean()
        .expect("distinct new files colliding on same raw 24-hex ID must merge cleanly");
    verify_pbxproj_integrity(&col_res.document).expect("collision-broken graph integrity");
    assert!(
        col_res.content.contains("DiscoverCoordinator.swift")
            && col_res.content.contains("ShareCoordinator.swift")
    );
}

// ---------------------------------------------------------------------------
// 2. Semantic .pbxproj 3-Way Merge Unit Tests
// ---------------------------------------------------------------------------

#[test]
fn concurrent_disjoint_file_additions_merge_cleanly() {
    let base = FixtureBuilder::base().render();

    let mut ours_b = FixtureBuilder::base();
    ours_b.add_file(
        "AA0000000000000000000001",
        "AA0000000000000000000002",
        "Alpha.swift",
        None,
    );
    ours_b.set_debug_setting("ENABLE_ALPHA", PbxValue::String("YES".to_string()));
    let ours = ours_b.render();

    let mut theirs_b = FixtureBuilder::base();
    theirs_b.add_file(
        "BB0000000000000000000001",
        "BB0000000000000000000002",
        "Beta.swift",
        None,
    );
    theirs_b.set_debug_setting("ENABLE_BETA", PbxValue::String("YES".to_string()));
    let theirs = theirs_b.render();

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).expect("merge AB");
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).expect("merge BA");
    assert_eq!(ab, ba, "3-way merge must be strictly commutative");

    let res = ab.into_clean().expect("must merge cleanly");
    verify_pbxproj_integrity(&res.document).expect("merged graph must be valid");
    let graph = PbxGraph::from_document(&res.document).unwrap();

    let app_group = graph.group("444444444444444444444402").unwrap();
    let child_paths: BTreeSet<&str> = app_group
        .children
        .iter()
        .filter_map(|id| graph.file_reference(id)?.path.as_deref())
        .collect();
    assert_eq!(
        child_paths,
        BTreeSet::from(["Alpha.swift", "Beta.swift", "Legacy.swift", "main.swift"])
    );

    let cfg = graph
        .build_configuration("666666666666666666666603")
        .unwrap();
    assert_eq!(
        cfg.build_settings
            .get("ENABLE_ALPHA")
            .and_then(PbxValue::as_str),
        Some("YES")
    );
    assert_eq!(
        cfg.build_settings
            .get("ENABLE_BETA")
            .and_then(PbxValue::as_str),
        Some("YES")
    );
}

#[test]
fn concurrent_same_file_different_ids_deduplicate_to_deterministic_sha256_id() {
    let base = FixtureBuilder::base().render();

    let mut ours_b = FixtureBuilder::base();
    ours_b.add_file(
        "AAAA11111111111111111111",
        "AAAA22222222222222222222",
        "Shared.swift",
        None,
    );
    let ours = ours_b.render();

    let mut theirs_b = FixtureBuilder::base();
    theirs_b.add_file(
        "BBBB11111111111111111111",
        "BBBB22222222222222222222",
        "Shared.swift",
        None,
    );
    let theirs = theirs_b.render();

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).expect("merge AB");
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).expect("merge BA");
    assert_eq!(ab, ba, "same-file ID dedup must be strictly commutative");

    let res = ab
        .into_clean()
        .expect("same-file addition must deduplicate cleanly");
    assert_eq!(res.stats.objects_deduplicated, 2);
    verify_pbxproj_integrity(&res.document).expect("integrity check must pass");

    let expected_fref_id = deterministic_pbx_id("PBXFileReference::App::Shared.swift");
    let expected_bf_id =
        deterministic_pbx_id("PBXBuildFile::App::PBXSourcesBuildPhase::App/Shared.swift");
    assert_eq!(expected_fref_id.len(), 24);
    assert!(expected_fref_id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')));
    assert_eq!(expected_bf_id.len(), 24);
    assert!(expected_bf_id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')));

    let graph = PbxGraph::from_document(&res.document).unwrap();
    let fref = graph
        .file_reference(&expected_fref_id)
        .expect("deduplicated PBXFileReference must exist under SHA-256 ID");
    assert_eq!(fref.path.as_deref(), Some("Shared.swift"));

    let bf = graph
        .build_file(&expected_bf_id)
        .expect("deduplicated PBXBuildFile must exist under SHA-256 ID");
    assert_eq!(
        bf.file_ref.as_deref(),
        Some(expected_fref_id.as_str()),
        "PBXBuildFile.fileRef must point to deduplicated SHA-256 ID"
    );

    // Ensure old random IDs are completely gone and group/phase contain exactly one entry for Shared.swift
    assert!(graph.file_reference("AAAA11111111111111111111").is_none());
    assert!(graph.file_reference("BBBB11111111111111111111").is_none());
    let app_group = graph.group("444444444444444444444402").unwrap();
    assert_eq!(
        app_group
            .children
            .iter()
            .filter(|id| *id == &expected_fref_id)
            .count(),
        1
    );
    let Some(PbxObject::SourcesBuildPhase(sources)) = graph.objects.get("555555555555555555555501")
    else {
        panic!("expected Sources build phase");
    };
    assert_eq!(
        sources
            .files
            .iter()
            .filter(|id| *id == &expected_bf_id)
            .count(),
        1
    );
}

#[test]
fn swiftpm_same_repo_different_url_forms_deduplicate() {
    let base = FixtureBuilder::base().render();

    let mut ours_b = FixtureBuilder::base();
    ours_b.add_package(
        "CC0000000000000000000001",
        "https://github.com/apple/swift-collections.git",
        "CC0000000000000000000002",
        "Collections",
    );
    let ours = ours_b.render();

    let mut theirs_b = FixtureBuilder::base();
    theirs_b.add_package(
        "DD0000000000000000000001",
        "https://github.com/apple/swift-collections.git",
        "DD0000000000000000000002",
        "Collections",
    );
    let theirs = theirs_b.render();

    assert_eq!(
        normalize_repo_url("git@github.com:Apple/Swift-Collections.git"),
        normalize_repo_url("https://github.com/apple/swift-collections/")
    );

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).unwrap();
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).unwrap();
    assert_eq!(ab, ba);
    let res = ab
        .into_clean()
        .expect("identical SwiftPM package must dedup");
    assert_eq!(res.stats.objects_deduplicated, 2);
}

#[test]
fn delete_vs_unmodified_removes_file_and_references_cleanly() {
    let base = FixtureBuilder::base().render();

    let mut ours_b = FixtureBuilder::base();
    ours_b.remove_file_by_path("Legacy.swift");
    let ours = ours_b.render();

    let mut theirs_b = FixtureBuilder::base();
    theirs_b.add_file(
        "EE0000000000000000000001",
        "EE0000000000000000000002",
        "Fresh.swift",
        None,
    );
    let theirs = theirs_b.render();

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).unwrap();
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).unwrap();
    assert_eq!(ab, ba);

    let res = ab
        .into_clean()
        .expect("delete-vs-unmodified must merge cleanly");
    assert_eq!(res.stats.objects_deleted, 2);
    verify_pbxproj_integrity(&res.document).expect("integrity must hold");

    let graph = PbxGraph::from_document(&res.document).unwrap();
    assert!(graph.file_reference("111111111111111111111102").is_none());
    assert!(graph.build_file("222222222222222222222202").is_none());
    assert!(graph.file_reference("EE0000000000000000000001").is_some());
}

#[test]
fn delete_vs_modify_returns_explicit_conflict() {
    let base = FixtureBuilder::base().render();

    let mut ours_b = FixtureBuilder::base();
    ours_b.remove_file_by_path("Legacy.swift");
    let ours = ours_b.render();

    // Case 1: theirs modifies Legacy.swift's PBXBuildFile compiler flags
    let mut theirs_bf = FixtureBuilder::base();
    theirs_bf.set_compiler_flags("Legacy.swift", "-fno-objc-arc");
    let outcome = merge_pbxproj_3way(&base, &ours, &theirs_bf.render()).unwrap();
    assert!(outcome.is_conflict());
    assert!(outcome
        .conflicts()
        .iter()
        .any(|c| c.kind == ConflictKind::DeleteVsModify));

    // Case 2: theirs modifies Legacy.swift's PBXFileReference fileEncoding
    let mut theirs_fr = FixtureBuilder::base();
    theirs_fr.set_file_encoding("111111111111111111111102", "4");
    let outcome2 = merge_pbxproj_3way(&base, &ours, &theirs_fr.render()).unwrap();
    assert!(outcome2.is_conflict());
    assert!(outcome2
        .conflicts()
        .iter()
        .any(|c| c.kind == ConflictKind::DeleteVsModify));

    // Case 3: delete-vs-reference (theirs adds a second target referencing deleted Legacy.swift)
    let mut theirs_ref = FixtureBuilder::base();
    theirs_ref.add_extra_target_build_file("FF0000000000000000000001", "111111111111111111111102");
    let outcome3 = merge_pbxproj_3way(&base, &ours, &theirs_ref.render()).unwrap();
    assert!(outcome3.is_conflict());
    assert!(outcome3
        .conflicts()
        .iter()
        .any(|c| c.kind == ConflictKind::DeleteVsReference));
}

#[test]
fn build_settings_disjoint_merge_and_scalar_conflict() {
    let base = FixtureBuilder::base().render();

    // Conflicting scalar edit to SWIFT_VERSION
    let mut ours_b = FixtureBuilder::base();
    ours_b.set_debug_setting("SWIFT_VERSION", PbxValue::String("6.0".to_string()));
    let mut theirs_b = FixtureBuilder::base();
    theirs_b.set_debug_setting("SWIFT_VERSION", PbxValue::String("5.10".to_string()));

    let outcome = merge_pbxproj_3way(&base, &ours_b.render(), &theirs_b.render()).unwrap();
    assert!(outcome.is_conflict());
    assert!(outcome.conflicts().iter().any(|c| {
        c.kind == ConflictKind::BuildSettingDivergence
            && c.field.as_deref() == Some("buildSettings.SWIFT_VERSION")
    }));

    // Delete-vs-modify on a buildSettings key also conflicts
    let mut ours_del = FixtureBuilder::base();
    ours_del.remove_debug_setting("SWIFT_VERSION");
    let outcome_dm = merge_pbxproj_3way(&base, &ours_del.render(), &theirs_b.render()).unwrap();
    assert!(outcome_dm.is_conflict());
    assert!(outcome_dm.conflicts().iter().any(|c| {
        c.kind == ConflictKind::BuildSettingDivergence
            && c.field.as_deref() == Some("buildSettings.SWIFT_VERSION")
    }));
}

#[test]
fn integrity_verifier_catches_dangling_refs_and_group_cycles() {
    // 1. Dangling fileRef
    let broken_ref = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		000000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 000000000000000000000003;
			mainGroup = 000000000000000000000002;
			targets = ();
		};
		000000000000000000000002 = {
			isa = PBXGroup;
			children = (DEAD00000000000000000001, );
			sourceTree = "<group>";
		};
		000000000000000000000003 = {
			isa = XCConfigurationList;
			buildConfigurations = ();
		};
	};
	rootObject = 000000000000000000000001;
}
"#;
    let doc = parse_pbxproj(broken_ref).unwrap();
    let violations = verify_pbxproj_integrity(&doc).unwrap_err();
    assert!(violations.iter().any(|v| matches!(
        v,
        IntegrityViolation::DanglingReference { target_id, .. } if target_id == "DEAD00000000000000000001"
    )));

    // 2. PBXGroup cycle A -> B -> A
    let cyclic = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		000000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 000000000000000000000004;
			mainGroup = 000000000000000000000002;
			targets = ();
		};
		000000000000000000000002 = {
			isa = PBXGroup;
			children = (000000000000000000000003, );
			sourceTree = "<group>";
		};
		000000000000000000000003 = {
			isa = PBXGroup;
			children = (000000000000000000000002, );
			sourceTree = "<group>";
		};
		000000000000000000000004 = {
			isa = XCConfigurationList;
			buildConfigurations = ();
		};
	};
	rootObject = 000000000000000000000001;
}
"#;
    let cyc_doc = parse_pbxproj(cyclic).unwrap();
    let cyc_violations = verify_pbxproj_integrity(&cyc_doc).unwrap_err();
    assert!(cyc_violations
        .iter()
        .any(|v| matches!(v, IntegrityViolation::GroupCycle { .. })));
}

// ---------------------------------------------------------------------------
// 3. Localizable.xcstrings 3-Way Merge Tests
// ---------------------------------------------------------------------------

#[test]
fn xcstrings_merges_concurrent_keys_and_locales_and_detects_conflicts() {
    let base = r#"{
  "sourceLanguage": "en",
  "strings": {
    "greeting": {
      "comment": "Home greeting",
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Hello"
          }
        }
      }
    },
    "obsolete": {
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Old"
          }
        }
      }
    }
  },
  "version": "1.0"
}"#;

    let ours = r#"{
  "sourceLanguage": "en",
  "strings": {
    "greeting": {
      "comment": "Home greeting",
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Hello"
          }
        },
        "fr": {
          "stringUnit": {
            "state": "translated",
            "value": "Bonjour"
          }
        }
      }
    },
    "alpha_only": {
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Alpha"
          }
        }
      }
    }
  },
  "version": "1.0"
}"#;

    let theirs = r#"{
  "sourceLanguage": "en",
  "strings": {
    "greeting": {
      "comment": "Home greeting",
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Hello"
          }
        },
        "ja": {
          "stringUnit": {
            "state": "translated",
            "value": "こんにちは"
          }
        }
      }
    },
    "obsolete": {
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Old"
          }
        }
      }
    },
    "beta_only": {
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "Beta"
          }
        }
      }
    }
  },
  "version": "1.0"
}"#;

    let ab = merge_xcstrings_3way(base, ours, theirs).unwrap();
    let ba = merge_xcstrings_3way(base, theirs, ours).unwrap();
    assert_eq!(ab, ba, "xcstrings 3-way merge must be commutative");

    let XcstringsMergeOutcome::Clean(res) = ab else {
        panic!("expected clean xcstrings merge");
    };
    let parsed: serde_json::Value = serde_json::from_str(&res.content).unwrap();
    let strings = parsed["strings"].as_object().unwrap();
    assert!(strings.contains_key("alpha_only"));
    assert!(strings.contains_key("beta_only"));
    assert!(!strings.contains_key("obsolete"));
    let greeting_locs = strings["greeting"]["localizations"].as_object().unwrap();
    assert_eq!(
        greeting_locs["en"]["stringUnit"]["value"].as_str(),
        Some("Hello")
    );
    assert_eq!(
        greeting_locs["fr"]["stringUnit"]["value"].as_str(),
        Some("Bonjour")
    );
    assert_eq!(
        greeting_locs["ja"]["stringUnit"]["value"].as_str(),
        Some("こんにちは")
    );

    // Divergent translation on same (key, locale) -> Conflict
    let ours_conflict = r#"{
  "sourceLanguage": "en",
  "strings": {
    "greeting": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hello!" } }
      }
    }
  },
  "version": "1.0"
}"#;
    let theirs_conflict = r#"{
  "sourceLanguage": "en",
  "strings": {
    "greeting": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hi there" } }
      }
    }
  },
  "version": "1.0"
}"#;
    let outcome = merge_xcstrings_3way(base, ours_conflict, theirs_conflict).unwrap();
    assert!(outcome.is_conflict());
    assert!(outcome.conflicts().iter().any(|c| {
        c.kind == XcstringsConflictKind::TranslationDivergence
            && c.string_key == "greeting"
            && c.locale.as_deref() == Some("en")
    }));
}

#[test]
fn xcstrings_formats_like_xcode_and_round_trips_unchanged_with_zero_diff() {
    // Exact Xcode 15+ / `xcstringstool` output format:
    // - 2-space indent
    // - `" : "` key-value separator (space before AND after colon)
    // - top-level key order: `sourceLanguage`, `strings`, `version`
    // - deterministic sorted string & localization keys
    // - empty objects formatted across two lines (`{\n\n<indent>}`)
    let xcode_catalog = "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"cancel_button\" : {\n\n    },\n    \"greeting\" : {\n      \"comment\" : \"Home / Welcome\",\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello\"\n          }\n        },\n        \"ja\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"こんにちは\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n";

    // Unchanged 3-way merge must round-trip with 0 line/byte diffs
    let unchanged = merge_xcstrings_3way(xcode_catalog, xcode_catalog, xcode_catalog).unwrap();
    let XcstringsMergeOutcome::Clean(unchanged_res) = unchanged else {
        panic!("expected clean unchanged xcstrings merge");
    };
    assert_eq!(
        unchanged_res.content, xcode_catalog,
        "unchanged Xcode .xcstrings must round-trip with 0 line diffs"
    );

    // Same catalog without trailing newline (exact raw `xcstringstool` output) also round-trips cleanly
    let xcode_no_nl = xcode_catalog.trim_end_matches('\n');
    let unchanged_no_nl = merge_xcstrings_3way(xcode_no_nl, xcode_no_nl, xcode_no_nl).unwrap();
    let XcstringsMergeOutcome::Clean(unchanged_no_nl_res) = unchanged_no_nl else {
        panic!("expected clean unchanged xcstrings merge without trailing newline");
    };
    assert_eq!(
        unchanged_no_nl_res.content, xcode_no_nl,
        "unchanged Xcode .xcstrings without trailing newline must round-trip with 0 diffs"
    );

    // Clean merge with concurrent additions must preserve `" : "` formatting,
    // top-level key order (`sourceLanguage`, `strings`, `version`), and sorted string keys
    let ours = "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"alpha\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Alpha\"\n          }\n        }\n      }\n    },\n    \"cancel_button\" : {\n\n    },\n    \"greeting\" : {\n      \"comment\" : \"Home / Welcome\",\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello\"\n          }\n        },\n        \"ja\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"こんにちは\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n";
    let theirs = "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"cancel_button\" : {\n\n    },\n    \"greeting\" : {\n      \"comment\" : \"Home / Welcome\",\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello\"\n          }\n        },\n        \"fr\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Bonjour\"\n          }\n        },\n        \"ja\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"こんにちは\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n";

    let merged = merge_xcstrings_3way(xcode_catalog, ours, theirs).unwrap();
    let XcstringsMergeOutcome::Clean(merged_res) = merged else {
        panic!("expected clean xcstrings merge");
    };
    assert!(
        merged_res.content.contains("\"sourceLanguage\" : \"en\""),
        "merged xcstrings must use Xcode \" : \" separator:\n{}",
        merged_res.content
    );
    assert!(
        !merged_res.content.contains("\": "),
        "merged xcstrings must not use serde_json's \": \" separator:\n{}",
        merged_res.content
    );

    let pos_source = merged_res.content.find("\"sourceLanguage\" : ").unwrap();
    let pos_strings = merged_res.content.find("\"strings\" : ").unwrap();
    let pos_version = merged_res.content.find("\"version\" : ").unwrap();
    assert!(
        pos_source < pos_strings && pos_strings < pos_version,
        "top-level key order must be sourceLanguage < strings < version"
    );

    let pos_alpha = merged_res.content.find("\"alpha\" : ").unwrap();
    let pos_cancel = merged_res.content.find("\"cancel_button\" : ").unwrap();
    let pos_greeting = merged_res.content.find("\"greeting\" : ").unwrap();
    assert!(
        pos_alpha < pos_cancel && pos_cancel < pos_greeting,
        "string keys must stay deterministically sorted"
    );
}

#[test]
fn xcstrings_preserves_ours_colon_spacing_style_xcode_and_standard_json() {
    // 1. Xcode `" : "` style catalog: adding 1 string on theirs leaves every existing line verbatim.
    let xcode_base = "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"cancel_button\" : {\n\n    },\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello: World\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n";
    let xcode_theirs = "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"cancel_button\" : {\n\n    },\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello: World\"\n          }\n        }\n      }\n    },\n    \"ok_button\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"OK\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n";
    let XcstringsMergeOutcome::Clean(xcode_merged) =
        merge_xcstrings_3way(xcode_base, xcode_base, xcode_theirs).unwrap()
    else {
        panic!("Xcode-style catalog merge must be clean");
    };
    assert_eq!(
        xcode_merged.content, xcode_theirs,
        "Xcode-style catalog adding 1 string must match verbatim without reformatting existing lines"
    );
    assert!(xcode_merged.content.contains("\"sourceLanguage\" : \"en\""));
    assert!(!xcode_merged.content.contains("\"sourceLanguage\": "));

    // 2. Standard JSON `": "` style catalog: adding 1 string keeps `": "` and `{}` everywhere
    // without rewriting any existing line!
    let std_base = "{\n  \"sourceLanguage\": \"en\",\n  \"strings\": {\n    \"cancel_button\": {},\n    \"greeting\": {\n      \"localizations\": {\n        \"en\": {\n          \"stringUnit\": {\n            \"state\": \"translated\",\n            \"value\": \"Hello : World\"\n          }\n        }\n      }\n    }\n  },\n  \"version\": \"1.0\"\n}\n";
    let std_theirs = "{\n  \"sourceLanguage\": \"en\",\n  \"strings\": {\n    \"cancel_button\": {},\n    \"greeting\": {\n      \"localizations\": {\n        \"en\": {\n          \"stringUnit\": {\n            \"state\": \"translated\",\n            \"value\": \"Hello : World\"\n          }\n        }\n      }\n    },\n    \"ok_button\": {\n      \"localizations\": {\n        \"en\": {\n          \"stringUnit\": {\n            \"state\": \"translated\",\n            \"value\": \"OK\"\n          }\n        }\n      }\n    }\n  },\n  \"version\": \"1.0\"\n}\n";
    let XcstringsMergeOutcome::Clean(std_unchanged) =
        merge_xcstrings_3way(std_base, std_base, std_base).unwrap()
    else {
        panic!("unchanged standard-JSON catalog must round-trip cleanly");
    };
    assert_eq!(
        std_unchanged.content, std_base,
        "unchanged standard JSON `\": \"` catalog must round-trip with 0 byte diffs"
    );
    let XcstringsMergeOutcome::Clean(std_merged) =
        merge_xcstrings_3way(std_base, std_base, std_theirs).unwrap()
    else {
        panic!("standard JSON catalog adding 1 string must merge cleanly");
    };
    assert_eq!(
        std_merged.content, std_theirs,
        "standard JSON `\": \"` catalog adding 1 string must keep `\": \"` and `{{}}` without rewriting existing lines"
    );
    assert!(std_merged.content.contains("\"sourceLanguage\": \"en\""));
    assert!(!std_merged.content.contains("\"sourceLanguage\" : "));
}

// ---------------------------------------------------------------------------
// 4. Migration Collision Guard Tests (SQL/GRDB + SwiftData)
// ---------------------------------------------------------------------------

#[test]
fn migration_guard_catches_sql_grdb_and_swiftdata_collisions() {
    assert_eq!(parse_sql_migration_prefix("0015_a.sql"), Some(15));
    assert_eq!(parse_sql_migration_prefix("v15_users.sql"), Some(15));
    assert_eq!(parse_sql_migration_prefix("V0015__tokens.sql"), Some(15));
    assert_eq!(parse_sql_migration_prefix("15-init.sql"), Some(15));
    assert_eq!(parse_sql_migration_prefix("schema.sql"), None);

    let tmp = TempDir::new().unwrap();
    let branch_a = tmp.path().join("branch_a");
    let branch_b = tmp.path().join("branch_b");
    fs::create_dir_all(branch_a.join("Migrations")).unwrap();
    fs::create_dir_all(branch_b.join("Migrations")).unwrap();
    fs::create_dir_all(branch_a.join("Models")).unwrap();
    fs::create_dir_all(branch_b.join("Models")).unwrap();

    // Shared unchanged base migration + shared base SwiftData V1 across both branches -> must NOT collide
    let shared_sql = "CREATE TABLE users (id INTEGER PRIMARY KEY);";
    fs::write(branch_a.join("Migrations/0001_init.sql"), shared_sql).unwrap();
    fs::write(branch_b.join("Migrations/0001_init.sql"), shared_sql).unwrap();

    let shared_v1 = r#"
import SwiftData
enum SchemaV1: VersionedSchema {
    static var versionIdentifier = Schema.Version(1, 0, 0)
    static var models: [any PersistentModel.Type] { [] }
}
"#;
    fs::write(branch_a.join("Models/SchemaV1.swift"), shared_v1).unwrap();
    fs::write(branch_b.join("Models/SchemaV1.swift"), shared_v1).unwrap();

    // Colliding SQL migrations: 0015_a.sql vs v15_b.sql
    fs::write(
        branch_a.join("Migrations/0015_a.sql"),
        "ALTER TABLE users ADD COLUMN bio TEXT;",
    )
    .unwrap();
    fs::write(
        branch_b.join("Migrations/v15_b.sql"),
        "ALTER TABLE users ADD COLUMN handle TEXT;",
    )
    .unwrap();

    // Colliding SwiftData Schema.Version(2, 0, 0) + ignored comment/string false-positive traps
    fs::write(
        branch_a.join("Models/SchemaV2Profile.swift"),
        r#"
// Schema.Version(9, 9, 9) in comment must be ignored
let doc = "Schema.Version(9, 9, 9)"
enum SchemaV2Profile: VersionedSchema {
    static var versionIdentifier = Schema.Version(2, 0, 0)
}
"#,
    )
    .unwrap();
    fs::write(
        branch_b.join("Models/SchemaV2Billing.swift"),
        r#"
/* nested /* Schema.Version(9, 9, 9) */ comment */
enum SchemaV2Billing: VersionedSchema {
    static var versionIdentifier: Schema.Version = .init(2, 0, 0)
}
"#,
    )
    .unwrap();

    let report = detect_migration_collisions(&[&branch_a, &branch_b]).unwrap();
    assert!(report.has_collisions());
    assert_eq!(
        report.collisions.len(),
        2,
        "expected exactly 1 SQL collision (15) and 1 SwiftData collision (2.0.0), got: {:?}",
        report.collisions
    );
    assert!(report
        .collisions
        .iter()
        .any(|c| matches!(c, MigrationCollision::SqlPrefix { prefix: 15, .. })));
    assert!(report.collisions.iter().any(|c| matches!(
        c,
        MigrationCollision::SwiftDataVersion {
            version,
            ..
        } if *version == SwiftDataVersion::new(2, 0, 0)
    )));

    // GRDB registerMigration collision in-memory
    let grdb_report = detect_migration_collisions_in_memory(&[
        MigrationFileInput::new(
            0,
            "DB/MigratorA.swift",
            r#"migrator.registerMigration("0022_add_cache") { db in }"#,
        ),
        MigrationFileInput::new(
            0,
            "DB/MigratorB.swift",
            r#"migrator.registerMigration("v22_add_metrics") { db in }"#,
        ),
    ]);
    assert!(grdb_report
        .collisions
        .iter()
        .any(|c| matches!(c, MigrationCollision::SqlPrefix { prefix: 22, .. })));
}

#[test]
fn path_normalization_handles_dot_segments_and_slashes() {
    assert_eq!(
        normalize_path("./App//Sources/../Alpha.swift"),
        "App/Alpha.swift"
    );
    assert_eq!(normalize_path("App\\Sub\\File.swift"), "App/Sub/File.swift");
}

#[test]
fn nested_subgroup_concurrent_additions_deduplicate_group_and_merge_children() {
    let base = FixtureBuilder::base().render();

    // Branch A adds subgroup `App/Networking` (ID GA1) with `Client.swift`
    let mut doc_a = parse_pbxproj(&base).unwrap();
    {
        let objs = doc_a.objects_mut().unwrap();
        objs.push(DictEntry::new(
            "FA0000000000000000000001",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("lastKnownFileType", "sourcecode.swift"),
                DictEntry::string("path", "Client.swift"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
        ));
        objs.push(DictEntry::new(
            "GA0000000000000000000001",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXGroup"),
                DictEntry::new(
                    "children",
                    PbxValue::Array(vec![ArrayItem::string("FA0000000000000000000001", None)]),
                ),
                DictEntry::string("path", "Networking"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
        ));
        let app_grp = objs
            .iter_mut()
            .find(|e| e.key == "444444444444444444444402")
            .unwrap();
        app_grp
            .value
            .as_dict_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.key == "children")
            .unwrap()
            .value
            .as_array_mut()
            .unwrap()
            .push(ArrayItem::string("GA0000000000000000000001", None));
    }

    // Branch B adds the SAME subgroup `App/Networking` (different random ID GB1) with `Response.swift`
    let mut doc_b = parse_pbxproj(&base).unwrap();
    {
        let objs = doc_b.objects_mut().unwrap();
        objs.push(DictEntry::new(
            "FB0000000000000000000001",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("lastKnownFileType", "sourcecode.swift"),
                DictEntry::string("path", "Response.swift"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
        ));
        objs.push(DictEntry::new(
            "GB0000000000000000000001",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXGroup"),
                DictEntry::new(
                    "children",
                    PbxValue::Array(vec![ArrayItem::string("FB0000000000000000000001", None)]),
                ),
                DictEntry::string("path", "Networking"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
        ));
        let app_grp = objs
            .iter_mut()
            .find(|e| e.key == "444444444444444444444402")
            .unwrap();
        app_grp
            .value
            .as_dict_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.key == "children")
            .unwrap()
            .value
            .as_array_mut()
            .unwrap()
            .push(ArrayItem::string("GB0000000000000000000001", None));
    }

    let ours = serialize_pbxproj(&doc_a);
    let theirs = serialize_pbxproj(&doc_b);

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).unwrap();
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).unwrap();
    assert_eq!(ab, ba);

    let res = ab
        .into_clean()
        .expect("concurrent subgroup additions must merge cleanly");
    assert_eq!(res.stats.objects_deduplicated, 1);
    verify_pbxproj_integrity(&res.document).expect("graph integrity must hold");

    let expected_grp_id = deterministic_pbx_id("PBXGroup::App::Networking");
    let graph = PbxGraph::from_document(&res.document).unwrap();
    let net_grp = graph
        .group(&expected_grp_id)
        .expect("Networking group must deduplicate to SHA-256 ID");
    let child_paths: BTreeSet<&str> = net_grp
        .children
        .iter()
        .filter_map(|id| graph.file_reference(id)?.path.as_deref())
        .collect();
    assert_eq!(
        child_paths,
        BTreeSet::from(["Client.swift", "Response.swift"])
    );
}

#[test]
fn xcstrings_same_new_key_disjoint_locales_and_delete_vs_modify_locale() {
    let base = r#"{
  "sourceLanguage": "en",
  "strings": {
    "shared": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hi" } },
        "fr": { "stringUnit": { "state": "translated", "value": "Salut" } }
      }
    }
  },
  "version": "1.0"
}"#;

    // Concurrent addition of brand-new key `welcome` with disjoint locales (`en` vs `ja`)
    let ours = r#"{
  "sourceLanguage": "en",
  "strings": {
    "shared": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hi" } },
        "fr": { "stringUnit": { "state": "translated", "value": "Salut" } }
      }
    },
    "welcome": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Welcome" } }
      }
    }
  },
  "version": "1.0"
}"#;
    let theirs = r#"{
  "sourceLanguage": "en",
  "strings": {
    "shared": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hi" } },
        "fr": { "stringUnit": { "state": "translated", "value": "Salut" } }
      }
    },
    "welcome": {
      "localizations": {
        "ja": { "stringUnit": { "state": "translated", "value": "ようこそ" } }
      }
    }
  },
  "version": "1.0"
}"#;

    let ab = merge_xcstrings_3way(base, ours, theirs).unwrap();
    let ba = merge_xcstrings_3way(base, theirs, ours).unwrap();
    assert_eq!(ab, ba);
    let XcstringsMergeOutcome::Clean(res) = ab else {
        panic!("same new key with disjoint locales must merge cleanly");
    };
    let parsed: serde_json::Value = serde_json::from_str(&res.content).unwrap();
    let welcome_locs = parsed["strings"]["welcome"]["localizations"]
        .as_object()
        .unwrap();
    assert_eq!(welcome_locs.len(), 2);
    assert!(welcome_locs.contains_key("en"));
    assert!(welcome_locs.contains_key("ja"));

    // Delete-vs-modify on a single locale `fr` -> explicit DeleteVsModify conflict
    let ours_del_fr = r#"{
  "sourceLanguage": "en",
  "strings": {
    "shared": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hi" } }
      }
    }
  },
  "version": "1.0"
}"#;
    let theirs_mod_fr = r#"{
  "sourceLanguage": "en",
  "strings": {
    "shared": {
      "localizations": {
        "en": { "stringUnit": { "state": "translated", "value": "Hi" } },
        "fr": { "stringUnit": { "state": "translated", "value": "Bonjour" } }
      }
    }
  },
  "version": "1.0"
}"#;
    let dm = merge_xcstrings_3way(base, ours_del_fr, theirs_mod_fr).unwrap();
    assert!(dm.is_conflict());
    assert!(dm.conflicts().iter().any(|c| {
        c.kind == XcstringsConflictKind::DeleteVsModify
            && c.string_key == "shared"
            && c.locale.as_deref() == Some("fr")
    }));
}

#[test]
fn migration_guard_rejects_escaping_symlink_and_detects_same_file_swiftdata_dup() {
    let report = detect_migration_collisions_in_memory(&[MigrationFileInput::new(
        0,
        "Models/AllSchemas.swift",
        r#"
enum SchemaV3A: VersionedSchema {
    static var versionIdentifier = Schema.Version(3, 1, 0)
}
enum SchemaV3B: VersionedSchema {
    static var versionIdentifier = Schema.Version(3, 1, 0)
}
"#,
    )]);
    assert!(report.collisions.iter().any(|c| matches!(
        c,
        MigrationCollision::SwiftDataVersion { version, entries }
            if *version == SwiftDataVersion::new(3, 1, 0) && entries.len() == 2
    )));

    #[cfg(unix)]
    {
        let outer = TempDir::new().unwrap();
        let root = outer.path().join("repo");
        let outside = outer.path().join("outside.sql");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, "SELECT 1;").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("0001_escape.sql")).unwrap();

        let err = detect_migration_collisions(&[&root]).unwrap_err();
        assert!(
            err.to_string().contains("escapes migration scan root"),
            "unexpected error: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4b. P0/P1 Merge Regression Tests (05-1, 05-2, 05-3)
// ---------------------------------------------------------------------------

#[test]
fn p0_05_3_xcode16_sync_group_delete_vs_reference_and_proxy_refs() {
    // Part 1: Exact Xcode 16 synchronized folder scenario:
    // base has PBXFileSystemSynchronizedRootGroup "Shared";
    // ours deletes "Shared";
    // theirs adds new target "Tool" referencing "Shared" in fileSystemSynchronizedGroups.
    let shared_id = "AAAA00000000000000000001";
    let base = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 77;
	objects = {{
		{shared_id} /* Shared */ = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			path = Shared;
			sourceTree = "<group>";
		}};
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{
			isa = PBXGroup;
			children = (
				{shared_id} /* Shared */,
				333333333333333333333301 /* App */,
			);
			sourceTree = "<group>";
		}};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 6.0; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (555555555555555555555501,);
			fileSystemSynchronizedGroups = ({shared_id},);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
    );

    // ours: deletes Shared sync group and removes it from mainGroup and App
    let ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 77;
	objects = {
		333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {
			isa = PBXGroup;
			children = (
				333333333333333333333301 /* App */,
			);
			sourceTree = "<group>";
		};
		555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
		666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 6.0; }; name = Debug; };
		666666666666666666666602 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		777777777777777777777701 /* App */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (555555555555555555555501,);
			fileSystemSynchronizedGroups = ();
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		};
		999999999999999999999901 /* Project object */ = {
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		};
	};
	rootObject = 999999999999999999999901;
}
"#;

    // theirs: keeps Shared and adds new target Tool referencing Shared in fileSystemSynchronizedGroups
    let theirs = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 77;
	objects = {{
		{shared_id} /* Shared */ = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			path = Shared;
			sourceTree = "<group>";
		}};
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		333333333333333333333302 /* Tool */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = Tool; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{
			isa = PBXGroup;
			children = (
				{shared_id} /* Shared */,
				333333333333333333333301 /* App */,
				333333333333333333333302 /* Tool */,
			);
			sourceTree = "<group>";
		}};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		555555555555555555555502 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 6.0; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		666666666666666666666603 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 6.0; }}; name = Debug; }};
		666666666666666666666604 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666603,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (555555555555555555555501,);
			fileSystemSynchronizedGroups = ({shared_id},);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		777777777777777777777702 /* Tool */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666604;
			buildPhases = (555555555555555555555502,);
			fileSystemSynchronizedGroups = ({shared_id},);
			name = Tool;
			productName = Tool;
			productReference = 333333333333333333333302;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701, 777777777777777777777702,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
    );

    let ab = merge_pbxproj_3way(&base, ours, &theirs).expect("merge AB must not crash");
    let ba = merge_pbxproj_3way(&base, &theirs, ours).expect("merge BA must not crash");
    assert!(
        ab.is_conflict(),
        "deleting Shared while Tool references it in fileSystemSynchronizedGroups MUST conflict, got clean"
    );
    assert!(
        ab.conflicts()
            .iter()
            .any(|c| c.kind == ConflictKind::DeleteVsReference),
        "expected DeleteVsReference conflict, got: {:?}",
        ab.conflicts()
    );
    assert!(ba.is_conflict(), "commutative merge BA must also conflict");

    // Part 2: Integrity verifier catches all newly covered reference fields + unknown isa 24-hex refs,
    // while allowing external cross-project PBXContainerItemProxy.remoteGlobalIDString without false positives.
    let dangling_doc = parse_pbxproj(
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = Sub.xcodeproj; sourceTree = "<group>"; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101,); sourceTree = "<group>"; };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = {}; name = Debug; };
		666666666666666666666602 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		777777777777777777777701 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = ();
			fileSystemSynchronizedGroups = (DEAD00000000000000000001,);
			name = App;
		};
		AA0000000000000000000010 = {
			isa = PBXFileSystemSynchronizedRootGroup;
			exceptions = (DEAD00000000000000000002,);
			path = Synced;
			sourceTree = "<group>";
		};
		AA0000000000000000000011 = {
			isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
			membershipExceptions = ("Excluded.swift",);
			target = DEAD00000000000000000003;
		};
		AA0000000000000000000012 = {
			isa = PBXContainerItemProxy;
			containerPortal = 999999999999999999999901;
			proxyType = 1;
			remoteGlobalIDString = DEAD00000000000000000004;
		};
		AA0000000000000000000013 = {
			isa = PBXContainerItemProxy;
			containerPortal = 111111111111111111111101;
			proxyType = 2;
			remoteGlobalIDString = EEEEEEEE0000000000000099;
		};
		AA0000000000000000000014 = {
			isa = PBXReferenceProxy;
			path = LibSub.a;
			remoteRef = DEAD00000000000000000005;
			sourceTree = BUILT_PRODUCTS_DIR;
		};
		AA0000000000000000000015 = {
			isa = PBXFutureXcodeObject;
			futureSingleRef = DEAD00000000000000000008;
			futureArrayRefs = (DEAD00000000000000000009,);
			futureDict = { nested = DEAD0000000000000000000A; };
		};
		999999999999999999999901 = {
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			projectReferences = (
				{
					ProductGroup = DEAD00000000000000000006;
					ProjectRef = DEAD00000000000000000007;
				},
			);
			targets = (777777777777777777777701,);
		};
	};
	rootObject = 999999999999999999999901;
}
"#,
    )
    .unwrap();

    let violations = verify_pbxproj_integrity(&dangling_doc).unwrap_err();
    let dangling_targets: BTreeSet<&str> = violations
        .iter()
        .filter_map(|v| match v {
            IntegrityViolation::DanglingReference { target_id, .. } => Some(target_id.as_str()),
            _ => None,
        })
        .collect();
    for expected in [
        "DEAD00000000000000000001", // fileSystemSynchronizedGroups
        "DEAD00000000000000000002", // exceptions
        "DEAD00000000000000000003", // PBXFileSystemSynchronizedBuildFileExceptionSet.target
        "DEAD00000000000000000004", // internal PBXContainerItemProxy.remoteGlobalIDString
        "DEAD00000000000000000005", // PBXReferenceProxy.remoteRef
        "DEAD00000000000000000006", // projectReferences.ProductGroup
        "DEAD00000000000000000007", // projectReferences.ProjectRef
        "DEAD00000000000000000008", // unknown isa scalar 24-hex
        "DEAD00000000000000000009", // unknown isa array 24-hex
        "DEAD0000000000000000000A", // unknown isa dict 24-hex
    ] {
        assert!(
            dangling_targets.contains(expected),
            "missing expected dangling reference {expected} in {violations:?}"
        );
    }
    assert!(
        !dangling_targets.contains("EEEEEEEE0000000000000099"),
        "external cross-project remoteGlobalIDString must NOT be flagged as dangling: {violations:?}"
    );

    // Part 3: Unknown future isa referencing a deleted object during 3-way merge MUST conflict.
    let future_theirs = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 77;
	objects = {{
		{shared_id} /* Shared */ = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			path = Shared;
			sourceTree = "<group>";
		}};
		BB0000000000000000000099 = {{
			isa = PBXFutureFeatureObject;
			linkedGroup = {shared_id};
		}};
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{
			isa = PBXGroup;
			children = (
				{shared_id} /* Shared */,
				333333333333333333333301 /* App */,
			);
			sourceTree = "<group>";
		}};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 6.0; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (555555555555555555555501,);
			fileSystemSynchronizedGroups = ({shared_id},);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
    );
    let future_outcome = merge_pbxproj_3way(&base, ours, &future_theirs).unwrap();
    assert!(
        future_outcome.is_conflict(),
        "unknown future isa referencing deleted object MUST conflict instead of leaving dangling ID"
    );
}

#[test]
fn p1_05_1_unnamed_shell_script_phase_divergent_edits_conflict() {
    let render_with_script = |script: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; }};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		555555555555555555555503 /* ShellScript */ = {{
			isa = PBXShellScriptBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			inputPaths = ();
			outputPaths = ();
			runOnlyForDeploymentPostprocessing = 0;
			shellPath = /bin/sh;
			shellScript = "{script}";
		}};
		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (
				555555555555555555555501,
				555555555555555555555503,
			);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    let base = render_with_script("echo base\\n");
    let ours = render_with_script("echo ours\\n");
    let theirs = render_with_script("echo theirs\\n");

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).expect("merge AB");
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).expect("merge BA");
    assert!(
        ab.is_conflict(),
        "divergent edits to the same unnamed PBXShellScriptBuildPhase MUST conflict instead of duplicating scripts"
    );
    assert!(ba.is_conflict(), "commutative merge BA must also conflict");
    assert!(
        ab.conflicts()
            .iter()
            .any(|c| c.field.as_deref() == Some("shellScript")),
        "expected conflict on shellScript, got: {:?}",
        ab.conflicts()
    );

    // Single-sided edit merges cleanly with exactly one script phase preserved.
    let single = merge_pbxproj_3way(&base, &ours, &base)
        .unwrap()
        .into_clean()
        .expect("single-sided edit to unnamed script phase must merge cleanly");
    let script_phase_count = single
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("isa") == Some("PBXShellScriptBuildPhase"))
        .count();
    assert_eq!(script_phase_count, 1);
}

#[test]
fn p1_05_2_anchor_based_build_phases_preserves_order_and_detects_same_slot_conflict() {
    let render_phases = |phases_defs: &str, phase_order: &[&str]| {
        let phase_list: String = phase_order
            .iter()
            .map(|id| format!("\t\t\t\t{id},\n"))
            .collect();
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; }};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
{phases_defs}		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (
{phase_list}			);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    let sources_id = "555555555555555555555501";
    let codegen_id = "5555555555555555555555AA";
    let frameworks_id = "555555555555555555555502";
    let lint_id = "5555555555555555555555BB";

    let codegen_def = format!(
        "\t\t{codegen_id} /* Codegen */ = {{isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); name = Codegen; runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = \"swiftgen\"; }};\n"
    );
    let frameworks_def = format!(
        "\t\t{frameworks_id} /* Frameworks */ = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};\n"
    );
    let lint_def = format!(
        "\t\t{lint_id} /* Lint */ = {{isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); name = Lint; runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = \"swiftlint\"; }};\n"
    );

    // Scenario A: ours inserts Codegen BEFORE Sources; theirs appends Frameworks AFTER Sources.
    // Merged buildPhases MUST preserve Codegen strictly BEFORE Sources, and Frameworks AFTER Sources!
    let base = render_phases("", &[sources_id]);
    let ours = render_phases(&codegen_def, &[codegen_id, sources_id]);
    let theirs = render_phases(&frameworks_def, &[sources_id, frameworks_id]);

    let ab = merge_pbxproj_3way(&base, &ours, &theirs).expect("merge AB");
    let ba = merge_pbxproj_3way(&base, &theirs, &ours).expect("merge BA");
    assert_eq!(ab, ba, "anchor-based buildPhases merge must be commutative");
    let res = ab
        .into_clean()
        .expect("disjoint anchor insertions must merge cleanly");
    verify_pbxproj_integrity(&res.document).expect("integrity must hold");

    let graph = PbxGraph::from_document(&res.document).unwrap();
    let target = graph
        .native_targets()
        .into_iter()
        .find(|t| t.id == "777777777777777777777701")
        .unwrap();
    let pos_codegen = target
        .build_phases
        .iter()
        .position(|id| id == codegen_id)
        .expect("Codegen phase present");
    let pos_sources = target
        .build_phases
        .iter()
        .position(|id| id == sources_id)
        .expect("Sources phase present");
    let pos_frameworks = target
        .build_phases
        .iter()
        .position(|id| id == frameworks_id)
        .expect("Frameworks phase present");
    assert!(
        pos_codegen < pos_sources && pos_sources < pos_frameworks,
        "Codegen MUST remain strictly before Sources and Frameworks after Sources; got order: {:?}",
        target.build_phases
    );

    // Scenario B: both branches insert different phases at the EXACT SAME anchor slot (before Sources) -> MUST conflict!
    let theirs_same_slot = render_phases(&lint_def, &[lint_id, sources_id]);
    let conflict_ab = merge_pbxproj_3way(&base, &ours, &theirs_same_slot).expect("conflict AB");
    let conflict_ba = merge_pbxproj_3way(&base, &theirs_same_slot, &ours).expect("conflict BA");
    assert!(
        conflict_ab.is_conflict(),
        "concurrent insertions of Codegen vs Lint at the exact same buildPhases anchor slot MUST conflict"
    );
    assert!(
        conflict_ba.is_conflict(),
        "commutative same-slot buildPhases conflict must also conflict"
    );

    // Scenario C: Anchor-based order preservation on `files` (ours inserts ZZFirst.swift before main.swift,
    // theirs appends AALast.swift after Legacy.swift) -> ZZFirst.swift stays strictly before main.swift!
    let base_files_pbx = FixtureBuilder::base().render();

    let mut f_ours = FixtureBuilder::base();
    f_ours.files.insert(
        0,
        (
            "AA1111111111111111111101".to_string(),
            "AA2222222222222222222201".to_string(),
            "ZZFirst.swift".to_string(),
            None,
        ),
    );
    let ours_files_pbx = f_ours.render();

    let mut f_theirs = FixtureBuilder::base();
    f_theirs.add_file(
        "BB1111111111111111111101",
        "BB2222222222222222222201",
        "AALast.swift",
        None,
    );
    let theirs_files_pbx = f_theirs.render();

    let files_ab = merge_pbxproj_3way(&base_files_pbx, &ours_files_pbx, &theirs_files_pbx)
        .expect("files merge AB");
    let files_ba = merge_pbxproj_3way(&base_files_pbx, &theirs_files_pbx, &ours_files_pbx)
        .expect("files merge BA");
    assert_eq!(
        files_ab, files_ba,
        "anchor-based files merge must be commutative"
    );
    let files_res = files_ab
        .into_clean()
        .expect("files anchor merge must succeed");
    let files_graph = PbxGraph::from_document(&files_res.document).unwrap();
    let sources_phase = files_graph
        .objects
        .get("555555555555555555555501")
        .and_then(|o| match o {
            PbxObject::SourcesBuildPhase(p) => Some(p),
            _ => None,
        })
        .unwrap();
    let pos_first = sources_phase
        .files
        .iter()
        .position(|id| id == "AA2222222222222222222201")
        .expect("ZZFirst.swift present");
    let pos_main = sources_phase
        .files
        .iter()
        .position(|id| id == "222222222222222222222201")
        .expect("main.swift present");
    let pos_last = sources_phase
        .files
        .iter()
        .position(|id| id == "BB2222222222222222222201")
        .expect("AALast.swift present");
    assert!(
        pos_first < pos_main && pos_main < pos_last,
        "ZZFirst.swift (inserted before main.swift) must stay strictly before main.swift, and AALast.swift after; got: {:?}",
        sources_phase.files
    );
}

#[test]
fn p1_09_1_trailing_build_phases_append_and_identical_unnamed_script_dedup() {
    let render_phases = |phases_defs: &str, phase_order: &[&str]| {
        let phase_list: String = phase_order
            .iter()
            .map(|id| format!("\t\t\t\t{id},\n"))
            .collect();
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; }};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		555555555555555555555502 /* Frameworks */ = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
{phases_defs}		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (
{phase_list}			);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    let sources_id = "555555555555555555555501";
    let frameworks_id = "555555555555555555555502";
    let swiftlint_id = "AA0000000000000000000001";
    let embed_id = "BB0000000000000000000002";
    let codegen_id = "CC0000000000000000000003";
    let unnamed_ours_id = "DD0000000000000000000001";
    let unnamed_theirs_id = "EE0000000000000000000002";

    let swiftlint_def = format!(
        "\t\t{swiftlint_id} /* SwiftLint */ = {{isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); name = SwiftLint; runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = \"swiftlint\\n\"; }};\n"
    );
    let embed_def = format!(
        "\t\t{embed_id} /* Embed */ = {{isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = \"\"; dstSubfolderSpec = 10; files = (); name = Embed; runOnlyForDeploymentPostprocessing = 0; }};\n"
    );
    let codegen_def = format!(
        "\t\t{codegen_id} /* Codegen */ = {{isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); name = Codegen; runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = \"swiftgen\\n\"; }};\n"
    );
    let unnamed_script_def = |id: &str, script: &str, inputs: &str| {
        format!(
            "\t\t{id} /* ShellScript */ = {{isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); inputPaths = ({inputs}); outputPaths = (); runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = \"{script}\"; }};\n"
        )
    };

    let base = render_phases("", &[sources_id, frameworks_id]);

    // (a) Two branches append DIFFERENT new phases (SwiftLint + Embed) to the trailing end of buildPhases
    // -> clean merge keeping BOTH (ours first, then theirs).
    let ours_append = render_phases(&swiftlint_def, &[sources_id, frameworks_id, swiftlint_id]);
    let theirs_append = render_phases(&embed_def, &[sources_id, frameworks_id, embed_id]);
    let trailing_res = merge_pbxproj_3way(&base, &ours_append, &theirs_append)
        .expect("trailing append must not error")
        .into_clean()
        .expect("concurrent trailing buildPhases appends must merge cleanly keeping both");
    verify_pbxproj_integrity(&trailing_res.document).expect("integrity must hold");
    let trailing_graph = PbxGraph::from_document(&trailing_res.document).unwrap();
    let trailing_target = trailing_graph
        .native_targets()
        .into_iter()
        .find(|t| t.id == "777777777777777777777701")
        .unwrap();
    assert_eq!(
        trailing_target.build_phases,
        vec![sources_id, frameworks_id, swiftlint_id, embed_id],
        "trailing append must preserve base phases followed by ours (SwiftLint) then theirs (Embed)"
    );
    assert!(
        trailing_res
            .warnings
            .iter()
            .any(|w| w.contains("buildPhases") && w.contains("SwiftLint") && w.contains("Embed")),
        "trailing append must emit a structured warning naming both phases, got: {:?}",
        trailing_res.warnings
    );

    // (b) Two branches add an IDENTICAL new unnamed PBXShellScriptBuildPhase at the SAME slot
    // (both trailing end and middle anchor) -> deduplicated to 1 phase cleanly!
    let ours_same_trail = render_phases(
        &unnamed_script_def(unnamed_ours_id, "echo lint\\n", "\"$(SRCROOT)/a.txt\","),
        &[sources_id, frameworks_id, unnamed_ours_id],
    );
    let theirs_same_trail = render_phases(
        &unnamed_script_def(unnamed_theirs_id, "echo lint\\n", "\"$(SRCROOT)/a.txt\","),
        &[sources_id, frameworks_id, unnamed_theirs_id],
    );
    let dedup_trail = merge_pbxproj_3way(&base, &ours_same_trail, &theirs_same_trail)
        .expect("same-slot trailing unnamed script merge")
        .into_clean()
        .expect("identical unnamed script at trailing slot must deduplicate cleanly");
    let trail_scripts: Vec<_> = dedup_trail
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("isa") == Some("PBXShellScriptBuildPhase"))
        .collect();
    assert_eq!(
        trail_scripts.len(),
        1,
        "identical unnamed scripts added at trailing slot must deduplicate to 1, got {}",
        trail_scripts.len()
    );
    assert!(dedup_trail.stats.objects_deduplicated >= 1);

    let ours_same_mid = render_phases(
        &unnamed_script_def(unnamed_ours_id, "echo gen\\n", ""),
        &[unnamed_ours_id, sources_id, frameworks_id],
    );
    let theirs_same_mid = render_phases(
        &unnamed_script_def(unnamed_theirs_id, "echo gen\\n", ""),
        &[unnamed_theirs_id, sources_id, frameworks_id],
    );
    let dedup_mid = merge_pbxproj_3way(&base, &ours_same_mid, &theirs_same_mid)
        .expect("same-slot middle unnamed script merge")
        .into_clean()
        .expect("identical unnamed script at middle slot must deduplicate cleanly");
    let mid_scripts: Vec<_> = dedup_mid
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("isa") == Some("PBXShellScriptBuildPhase"))
        .collect();
    assert_eq!(mid_scripts.len(), 1);

    // (c) Two branches add an IDENTICAL new unnamed PBXShellScriptBuildPhase at DIFFERENT slots
    // (ours before Sources, theirs after Frameworks) -> deduplicated to 1 phase (kept at ours slot)!
    let ours_diff_slot = render_phases(
        &unnamed_script_def(unnamed_ours_id, "echo sync\\n", ""),
        &[unnamed_ours_id, sources_id, frameworks_id],
    );
    let theirs_diff_slot = render_phases(
        &unnamed_script_def(unnamed_theirs_id, "echo sync\\n", ""),
        &[sources_id, frameworks_id, unnamed_theirs_id],
    );
    let dedup_diff = merge_pbxproj_3way(&base, &ours_diff_slot, &theirs_diff_slot)
        .expect("different-slot identical unnamed script merge")
        .into_clean()
        .expect("identical unnamed script at different slots must deduplicate to 1 cleanly");
    verify_pbxproj_integrity(&dedup_diff.document).expect("integrity must hold");
    let diff_scripts: Vec<_> = dedup_diff
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("isa") == Some("PBXShellScriptBuildPhase"))
        .collect();
    assert_eq!(
        diff_scripts.len(),
        1,
        "identical unnamed script at different slots must not run twice (expected 1, got {})",
        diff_scripts.len()
    );
    let diff_graph = PbxGraph::from_document(&dedup_diff.document).unwrap();
    let diff_target = diff_graph
        .native_targets()
        .into_iter()
        .find(|t| t.id == "777777777777777777777701")
        .unwrap();
    assert_eq!(diff_target.build_phases.len(), 3);
    assert_eq!(diff_target.build_phases[1], sources_id);
    assert_eq!(diff_target.build_phases[2], frameworks_id);
    assert!(
        dedup_diff.warnings.iter().any(|w| w
            .contains("deduplicated identical unnamed shell script")
            && w.contains("buildPhases")),
        "different-slot identical unnamed script dedup must emit a warning, got: {:?}",
        dedup_diff.warnings
    );

    // (d) Two branches insert DIFFERENT phases at the SAME middle anchor (before Frameworks) -> MUST still conflict!
    let ours_mid_conflict = render_phases(&codegen_def, &[sources_id, codegen_id, frameworks_id]);
    let theirs_mid_conflict =
        render_phases(&swiftlint_def, &[sources_id, swiftlint_id, frameworks_id]);
    let mid_conflict = merge_pbxproj_3way(&base, &ours_mid_conflict, &theirs_mid_conflict)
        .expect("middle anchor conflict must not error");
    assert!(
        mid_conflict.is_conflict(),
        "different phases inserted at the same middle anchor MUST still conflict"
    );
    assert!(
        mid_conflict
            .conflicts()
            .iter()
            .any(|c| c.kind == ConflictKind::OrderedListConflict),
        "expected OrderedListConflict, got {:?}",
        mid_conflict.conflicts()
    );

    // (e) Two branches add DIFFERENT unnamed scripts (different inputPaths) at the SAME middle anchor -> MUST conflict!
    let ours_diff_inputs = render_phases(
        &unnamed_script_def(unnamed_ours_id, "echo run\\n", "\"$(SRCROOT)/a.txt\","),
        &[unnamed_ours_id, sources_id, frameworks_id],
    );
    let theirs_diff_inputs = render_phases(
        &unnamed_script_def(unnamed_theirs_id, "echo run\\n", "\"$(SRCROOT)/b.txt\","),
        &[unnamed_theirs_id, sources_id, frameworks_id],
    );
    let diff_inputs_outcome = merge_pbxproj_3way(&base, &ours_diff_inputs, &theirs_diff_inputs)
        .expect("different unnamed scripts merge");
    assert!(
        diff_inputs_outcome.is_conflict(),
        "unnamed scripts with different inputPaths at same middle anchor must NOT deduplicate"
    );
}

#[test]
fn p1_09_item3_unnamed_script_dedup_keeps_ours_id_and_followup_edit_merges_cleanly() {
    let render_phases = |phases_defs: &str, phase_order: &[&str], swift_ver: &str| {
        let phase_list: String = phase_order
            .iter()
            .map(|id| format!("\t\t\t\t{id},\n"))
            .collect();
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; }};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		555555555555555555555502 /* Frameworks */ = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
{phases_defs}		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = {swift_ver}; }}; name = Debug; }};
		666666666666666666666602 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		777777777777777777777701 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 666666666666666666666602;
			buildPhases = (
{phase_list}			);
			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 666666666666666666666602;
			mainGroup = 444444444444444444444401;
			targets = (777777777777777777777701,);
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    let sources_id = "555555555555555555555501";
    let frameworks_id = "555555555555555555555502";
    let branch_a_id = "DD0000000000000000000001";
    let branch_b_id = "EE0000000000000000000002";

    let unnamed_script = |id: &str, script: &str| {
        format!(
            "\t\t{id} /* ShellScript */ = {{isa = PBXShellScriptBuildPhase; buildActionMask = 2147483647; files = (); inputPaths = (); outputPaths = (); runOnlyForDeploymentPostprocessing = 0; shellPath = /bin/sh; shellScript = \"{script}\"; }};\n"
        )
    };

    let base = render_phases("", &[sources_id, frameworks_id], "5.0");
    let branch_a_v1 = render_phases(
        &unnamed_script(branch_a_id, "echo sync\\n"),
        &[sources_id, frameworks_id, branch_a_id],
        "5.0",
    );
    let branch_b = render_phases(
        &unnamed_script(branch_b_id, "echo sync\\n"),
        &[sources_id, frameworks_id, branch_b_id],
        "5.0",
    );

    // (a) Merge branch A (ours) + branch B (theirs) adding identical unnamed script phase:
    // merged result MUST preserve branch A's original 24-hex ID (NOT synthesize a new SHA-256 ID).
    let merge1 = merge_pbxproj_3way(&base, &branch_a_v1, &branch_b)
        .expect("initial unnamed script dedup merge")
        .into_clean()
        .expect("identical unnamed script phase must merge cleanly");
    verify_pbxproj_integrity(&merge1.document).expect("merge1 integrity must hold");

    let merge1_scripts: Vec<_> = merge1
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("isa") == Some("PBXShellScriptBuildPhase"))
        .collect();
    assert_eq!(merge1_scripts.len(), 1);
    assert_eq!(
        merge1_scripts[0].key, branch_a_id,
        "deduplicated unnamed script phase must keep ours original 24-hex ID ({branch_a_id}), got {}",
        merge1_scripts[0].key
    );
    let merge1_graph = PbxGraph::from_document(&merge1.document).unwrap();
    let merge1_target = merge1_graph
        .native_targets()
        .into_iter()
        .find(|t| t.id == "777777777777777777777701")
        .unwrap();
    assert_eq!(
        merge1_target.build_phases,
        vec![sources_id, frameworks_id, branch_a_id],
        "target buildPhases must reference ours original unnamed script ID"
    );

    // (b) Branch A subsequently edits that same script phase and merges again onto the merged base
    // (common ancestor is branch_a_v1): MUST merge cleanly with ZERO DeleteVsModify conflicts!
    let branch_a_v2 = render_phases(
        &unnamed_script(branch_a_id, "echo sync --strict\\n"),
        &[sources_id, frameworks_id, branch_a_id],
        "5.0",
    );
    let merge2_main_takes_a = merge_pbxproj_3way(&branch_a_v1, &merge1.content, &branch_a_v2)
        .expect("follow-up merge into main must not error");
    assert!(
        !merge2_main_takes_a.is_conflict(),
        "follow-up edit on branch A MUST NOT hit DeleteVsModify conflict, got: {:?}",
        merge2_main_takes_a.conflicts()
    );
    let merge2_clean = merge2_main_takes_a.into_clean().unwrap();
    verify_pbxproj_integrity(&merge2_clean.document).expect("merge2 integrity must hold");
    let updated_script = merge2_clean
        .document
        .objects()
        .unwrap()
        .iter()
        .find(|e| e.key == branch_a_id)
        .expect("ours original unnamed script ID must survive follow-up merge");
    assert_eq!(
        updated_script.value.get_str("shellScript"),
        Some("echo sync --strict\n"),
        "follow-up edit to unnamed script must be preserved cleanly"
    );

    // Reverse direction (branch A merges main back into branch A) must also be clean.
    let merge2_a_takes_main = merge_pbxproj_3way(&branch_a_v1, &branch_a_v2, &merge1.content)
        .expect("reverse follow-up merge must not error");
    assert!(
        !merge2_a_takes_main.is_conflict(),
        "reverse follow-up merge must also be clean, got: {:?}",
        merge2_a_takes_main.conflicts()
    );

    // (c) Branch B (`theirs` in merge1, e.g. `feature` branch that still has `branch_b_id`)
    // subsequently edits its own unnamed script and merges back into main (merge1) — AND merges
    // main back into branch B: BOTH directions MUST succeed cleanly with ZERO DeleteVsModify!
    let branch_b_v2 = render_phases(
        &unnamed_script(branch_b_id, "echo sync --from-feature\\n"),
        &[sources_id, frameworks_id, branch_b_id],
        "5.0",
    );
    let merge2_main_takes_b = merge_pbxproj_3way(&branch_b, &merge1.content, &branch_b_v2)
        .expect("main merging follow-up edit from theirs branch must not error");
    assert!(
        !merge2_main_takes_b.is_conflict(),
        "theirs-branch follow-up edit MUST merge cleanly without DeleteVsModify, got: {:?}",
        merge2_main_takes_b.conflicts()
    );
    let merge2_b_clean = merge2_main_takes_b.into_clean().unwrap();
    verify_pbxproj_integrity(&merge2_b_clean.document)
        .expect("theirs follow-up integrity must hold");
    let b_scripts: Vec<_> = merge2_b_clean
        .document
        .objects()
        .unwrap()
        .iter()
        .filter(|e| e.value.get_str("isa") == Some("PBXShellScriptBuildPhase"))
        .collect();
    assert_eq!(b_scripts.len(), 1);
    assert_eq!(
        b_scripts[0].value.get_str("shellScript"),
        Some("echo sync --from-feature\n"),
        "theirs follow-up edit to unnamed script must be preserved"
    );

    let merge2_b_takes_main = merge_pbxproj_3way(&branch_b, &branch_b_v2, &merge1.content)
        .expect("theirs branch merging main back must not error");
    assert!(
        !merge2_b_takes_main.is_conflict(),
        "reverse theirs-branch follow-up merge MUST also be clean, got: {:?}",
        merge2_b_takes_main.conflicts()
    );
}

#[test]
fn p1_09_fix_a_conflict_sides_preserve_non_conflicting_changes_and_integrity() {
    // Base project with main.swift, Legacy.swift, Shared synchronized root group, Sources & Frameworks phases.
    let render = |extra_objs: &str,
                  extra_children: &str,
                  swift_ver: &str,
                  phases: &str,
                  extra_targets: &str,
                  extra_target_sync: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 77;
	objects = {{
		111111111111111111111101 /* main.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = main.swift; sourceTree = "<group>"; }};
		333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
{extra_objs}		444444444444444444444401 = {{
			isa = PBXGroup;
			children = (
				111111111111111111111101,
{extra_children}				333333333333333333333301,
			);
			sourceTree = "<group>";
		}};
		555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		555555555555555555555502 /* Frameworks */ = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		666666666666666666666601 /* Debug */ = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = {swift_ver}; }}; name = Debug; }};
		777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};
		888888888888888888888801 /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 777777777777777777777701;
			buildPhases = ({phases});
{extra_target_sync}			name = App;
			productName = App;
			productReference = 333333333333333333333301;
		}};
		999999999999999999999901 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = 777777777777777777777701;
			mainGroup = 444444444444444444444401;
			targets = (888888888888888888888801,{extra_targets});
		}};
	}};
	rootObject = 999999999999999999999901;
}}
"#
        )
    };

    let alpha_obj = "\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Alpha.swift; sourceTree = \"<group>\"; };\n";
    let beta_obj = "\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Beta.swift; sourceTree = \"<group>\"; };\n";
    let sync_obj = "\t\tAA1111111111111111111101 /* Shared */ = {isa = PBXFileSystemSynchronizedRootGroup; path = Shared; sourceTree = \"<group>\"; };\n";

    // Case: DeleteVsReference on Shared synchronized root group + clean Alpha.swift on ours + clean Beta.swift on theirs.
    let base = render(
        sync_obj,
        "\t\t\t\tAA1111111111111111111101,\n",
        "5.0",
        "555555555555555555555501, 555555555555555555555502,",
        "",
        "\t\t\tfileSystemSynchronizedGroups = (AA1111111111111111111101,);\n",
    );
    let ours = render(
        alpha_obj,
        "\t\t\t\t1111111111111111111111AA,\n",
        "5.0",
        "555555555555555555555501, 555555555555555555555502,",
        "",
        "",
    );
    let tool_objs = format!(
        "{sync_obj}{beta_obj}\t\tBB2222222222222222222201 /* Tool */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = Tool; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\tBB2222222222222222222202 /* Tool */ = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (); fileSystemSynchronizedGroups = (AA1111111111111111111101,); name = Tool; productName = Tool; productReference = BB2222222222222222222201; }};\n"
    );
    let theirs = render(
        &tool_objs,
        "\t\t\t\tAA1111111111111111111101,\n\t\t\t\t2222222222222222222222BB,\n\t\t\t\tBB2222222222222222222201,\n",
        "5.0",
        "555555555555555555555501, 555555555555555555555502,",
        " BB2222222222222222222202,",
        "\t\t\tfileSystemSynchronizedGroups = (AA1111111111111111111101,);\n",
    );

    assert!(
        merge_pbxproj_3way(&base, &ours, &theirs)
            .unwrap()
            .is_conflict(),
        "DeleteVsReference on Shared synchronized group must conflict"
    );

    let pair = resolve_pbxproj_conflict_sides(&base, &ours, &theirs)
        .expect("both conflict sides must resolve into valid merged documents");

    for (label, text) in [
        ("ours", &pair.ours_resolved),
        ("theirs", &pair.theirs_resolved),
    ] {
        let doc = parse_pbxproj(text).unwrap_or_else(|e| panic!("{label} side must parse: {e}"));
        verify_pbxproj_integrity(&doc)
            .unwrap_or_else(|v| panic!("{label} side must pass integrity check: {v:?}"));
        assert!(
            text.contains("Alpha.swift") && text.contains("Beta.swift"),
            "{label} side MUST retain BOTH Alpha.swift (ours) and Beta.swift (theirs):\n{text}"
        );
    }
    assert!(
        !pair.ours_resolved.contains("AA1111111111111111111101"),
        "ours side must keep Shared deleted with zero dangling refs"
    );
    assert!(
        pair.theirs_resolved.contains("AA1111111111111111111101"),
        "theirs side must resurrect Shared so Tool target keeps referencing it"
    );
}

#[test]
fn p1_09_rule1_verify_catches_unreachable_unparented_and_missing_required_refs() {
    // 1. Valid project with README.md and Info.plist in PBXGroup.children (NO PBXBuildFile)
    // MUST pass verify with 0 violations (never false-positive on group-only non-build files!).
    let valid_with_docs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		111111111111111111111102 /* README.md */ = {isa = PBXFileReference; path = README.md; sourceTree = "<group>"; };
		111111111111111111111103 /* Info.plist */ = {isa = PBXFileReference; path = Info.plist; sourceTree = "<group>"; };
		222222222222222222222201 /* main.swift in Sources */ = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 111111111111111111111102, 111111111111111111111103, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    verify_pbxproj_integrity(&parse_pbxproj(valid_with_docs).unwrap()).expect(
        "README.md and Info.plist in PBXGroup without PBXBuildFile must not trigger errors",
    );

    // 2. Counterexample GDEL: NewFile.swift is in PBXSourcesBuildPhase via PBXBuildFile, but NOT in any PBXGroup.children!
    let gdel_broken = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = NewFile.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_errs = verify_pbxproj_integrity(&parse_pbxproj(gdel_broken).unwrap())
        .expect_err("GDEL unparented PBXBuildFile.fileRef MUST fail verify");
    assert!(
        gdel_errs.iter().any(|v| matches!(
            v,
            IntegrityViolation::UnparentedBuildFileRef { file_ref_id, .. }
            if file_ref_id == "111111111111111111111101"
        )),
        "expected UnparentedBuildFileRef for GDEL, got: {gdel_errs:?}"
    );

    // 3. Counterexamples TDEL + X4 + FDEL orphan: unreachable XCBuildConfiguration, ExceptionSet, and PBXBuildFile
    let unreachable_broken = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		666666666666666666666699 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 6.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
		AA4444444444444444444401 = {isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = (Ignored.swift,); target = 888888888888888888888801; };
		BB5555555555555555555501 = {isa = PBXBuildFile; fileRef = 333333333333333333333301; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let unr_errs = verify_pbxproj_integrity(&parse_pbxproj(unreachable_broken).unwrap())
        .expect_err("TDEL/X4/FDEL unreachable objects MUST fail verify");
    for expected_id in [
        "666666666666666666666699",
        "AA4444444444444444444401",
        "BB5555555555555555555501",
    ] {
        assert!(
            unr_errs
                .iter()
                .any(|v| matches!(v, IntegrityViolation::UnreachableObject { id, .. } if id == expected_id)),
            "expected UnreachableObject for `{expected_id}`, got: {unr_errs:?}"
        );
    }

    // 4. Counterexample X5 + mandatory reference invariants:
    // - PBXReferenceProxy missing remoteRef
    // - PBXTargetDependency missing both target and targetProxy
    // - PBXBuildFile missing both fileRef and productRef
    // - XCConfigurationList with empty buildConfigurations = ()
    let missing_req_broken = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		222222222222222222222201 = {isa = PBXBuildFile; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		333333333333333333333399 = {isa = PBXReferenceProxy; fileType = archive.ar; path = libSub.a; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301, 333333333333333333333399,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (); defaultConfigurationName = Debug; };
		888888888888888888888800 = {isa = PBXTargetDependency; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); dependencies = (888888888888888888888800,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let req_detailed =
        verify_pbxproj_integrity_detailed(&parse_pbxproj(missing_req_broken).unwrap());
    let req_errs = req_detailed.violations;
    for (expected_id, expected_isa) in [
        ("333333333333333333333399", "PBXReferenceProxy"),
        ("888888888888888888888800", "PBXTargetDependency"),
        ("777777777777777777777701", "XCConfigurationList"),
    ] {
        assert!(
            req_errs.iter().any(|v| matches!(
                v,
                IntegrityViolation::MissingRequiredReference { id, isa, .. }
                if id == expected_id && isa == expected_isa
            )),
            "expected MissingRequiredReference for {expected_isa} `{expected_id}`, got: {req_errs:?}"
        );
    }
    // Empty `{isa = PBXBuildFile; }` (standard Xcode `(null) in Sources` artifact) is a warning,
    // NEVER a hard error.
    assert!(
        !req_errs.iter().any(|v| matches!(
            v,
            IntegrityViolation::MissingRequiredReference { id, .. }
            if id == "222222222222222222222201"
        )),
        "empty PBXBuildFile must be a warning, not a hard error: {req_errs:?}"
    );
    assert!(
        req_detailed
            .warnings
            .iter()
            .any(|w| w.contains("222222222222222222222201")),
        "expected warning for empty PBXBuildFile `222222222222222222222201`, got: {:?}",
        req_detailed.warnings
    );

    // 5. PBXTargetDependency with `productRef` (SwiftPM build tool plugins like Firefox Glean)
    // and empty `{isa = PBXBuildFile; }` both pass `verify_pbxproj_integrity` with 0 errors.
    let valid_plugin_dep = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = App.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		222222222222222222222202 = {isa = PBXBuildFile; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201, 222222222222222222222202,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		459F39E40000000000000001 = {isa = XCSwiftPackageProductDependency; package = 459F39E30000000000000001; productName = "plugin:GleanBuildPlugin"; };
		459F39E30000000000000001 = {isa = XCRemoteSwiftPackageReference; repositoryURL = "https://github.com/mozilla/glean-swift"; requirement = { kind = upToNextMajorVersion; minimumVersion = 52.0.0; }; };
		459F39E50000000000000001 = {isa = PBXTargetDependency; productRef = 459F39E40000000000000001; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); dependencies = (459F39E50000000000000001,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; packageReferences = (459F39E30000000000000001,); targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let plugin_res = verify_pbxproj_integrity_detailed(&parse_pbxproj(valid_plugin_dep).unwrap());
    assert!(
        plugin_res.violations.is_empty(),
        "PBXTargetDependency with productRef + empty PBXBuildFile must pass with 0 violations: {:?}",
        plugin_res.violations
    );
    assert_eq!(plugin_res.warnings.len(), 1);
}

#[test]
fn p1_09_rule3_n7_and_rule4_gdel_tdel_fdel_x4_x5_cascade_and_ids() {
    // --- N7 (Rule 3): DuplicateAddDivergence keeps original ours/theirs 24-hex IDs on each side ---
    let n7_render = |shared_obj: &str, shared_child: &str, clean_obj: &str, clean_child: &str| {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{shared_obj}{clean_obj}\t\t333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = ({shared_child}{clean_child}333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };
    let n7_base = n7_render("", "", "", "");
    let n7_ours = n7_render(
        "\t\t0000000000000000000000AA = {isa = PBXFileReference; fileEncoding = 4; path = Shared.swift; sourceTree = \"<group>\"; };\n",
        "0000000000000000000000AA, ",
        "\t\t1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n",
        "1111111111111111111111AA, ",
    );
    let n7_theirs = n7_render(
        "\t\tFFFFFFFFFFFFFFFFFFFFFFBB = {isa = PBXFileReference; fileEncoding = 10; path = Shared.swift; sourceTree = \"<group>\"; };\n",
        "FFFFFFFFFFFFFFFFFFFFFFBB, ",
        "\t\t2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n",
        "2222222222222222222222BB, ",
    );
    let n7_pair = resolve_pbxproj_conflict_sides(&n7_base, &n7_ours, &n7_theirs).unwrap();
    assert!(n7_pair.ours_fallback.is_none() && n7_pair.theirs_fallback.is_none());
    verify_pbxproj_integrity(&parse_pbxproj(&n7_pair.ours_resolved).unwrap()).unwrap();
    verify_pbxproj_integrity(&parse_pbxproj(&n7_pair.theirs_resolved).unwrap()).unwrap();
    assert!(
        n7_pair.ours_resolved.contains("0000000000000000000000AA")
            && !n7_pair.ours_resolved.contains("FFFFFFFFFFFFFFFFFFFFFFBB"),
        "N7 ours side MUST keep original ours ID 0000...AA:\n{}",
        n7_pair.ours_resolved
    );
    assert!(
        n7_pair.theirs_resolved.contains("FFFFFFFFFFFFFFFFFFFFFFBB")
            && !n7_pair.theirs_resolved.contains("0000000000000000000000AA"),
        "N7 theirs side MUST keep original theirs ID FFFF...BB:\n{}",
        n7_pair.theirs_resolved
    );
    assert!(
        n7_pair.ours_resolved.contains("Alpha.swift")
            && n7_pair.ours_resolved.contains("Beta.swift")
    );
    assert!(
        n7_pair.theirs_resolved.contains("Alpha.swift")
            && n7_pair.theirs_resolved.contains("Beta.swift")
    );

    // --- GDEL (Rule 4): ours deletes FeatureGroup; theirs adds NewFile.swift inside FeatureGroup + PBXBuildFile in Sources ---
    let gdel_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 444444444444444444444402, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444402 = {isa = PBXGroup; children = (); path = Feature; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 1111111111111111111111AA, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		111111111111111111111199 = {isa = PBXFileReference; path = NewFile.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		222222222222222222222299 = {isa = PBXBuildFile; fileRef = 111111111111111111111199; };
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 444444444444444444444402, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444402 = {isa = PBXGroup; children = (111111111111111111111199,); path = Feature; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201, 222222222222222222222299,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_pair = resolve_pbxproj_conflict_sides(gdel_base, gdel_ours, gdel_theirs).unwrap();
    assert!(gdel_pair.ours_fallback.is_none() && gdel_pair.theirs_fallback.is_none());
    verify_pbxproj_integrity(&parse_pbxproj(&gdel_pair.ours_resolved).unwrap()).unwrap();
    verify_pbxproj_integrity(&parse_pbxproj(&gdel_pair.theirs_resolved).unwrap()).unwrap();
    assert!(
        !gdel_pair.ours_resolved.contains("NewFile.swift")
            && gdel_pair.ours_resolved.contains("Alpha.swift")
            && gdel_pair.ours_resolved.contains("Beta.swift"),
        "GDEL ours side must cascade-delete unparented NewFile.swift + PBXBuildFile while keeping Alpha/Beta:\n{}",
        gdel_pair.ours_resolved
    );
    assert!(
        gdel_pair
            .ours_pruned
            .iter()
            .any(|p| p.contains("NewFile.swift")),
        "GDEL ours_pruned must name pruned NewFile.swift, got: {:?}",
        gdel_pair.ours_pruned
    );
    assert!(
        gdel_pair.theirs_resolved.contains("NewFile.swift")
            && gdel_pair
                .theirs_resolved
                .contains("222222222222222222222299")
            && gdel_pair.theirs_resolved.contains("Alpha.swift")
            && gdel_pair.theirs_resolved.contains("Beta.swift"),
        "GDEL theirs side must revive FeatureGroup + NewFile.swift while keeping Alpha/Beta"
    );

    // --- TDEL (Rule 4): ours deletes target App + its configs/phases; theirs edits App's Debug XCBuildConfiguration ---
    let tdel_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		777777777777777777777702 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777702; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let tdel_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 1111111111111111111111AA,); sourceTree = "<group>"; };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let tdel_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 6.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		777777777777777777777702 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777702; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let tdel_pair = resolve_pbxproj_conflict_sides(tdel_base, tdel_ours, tdel_theirs).unwrap();
    assert!(tdel_pair.ours_fallback.is_none() && tdel_pair.theirs_fallback.is_none());
    let tdel_ours_doc = parse_pbxproj(&tdel_pair.ours_resolved).unwrap();
    let tdel_theirs_doc = parse_pbxproj(&tdel_pair.theirs_resolved).unwrap();
    verify_pbxproj_integrity(&tdel_ours_doc).unwrap();
    verify_pbxproj_integrity(&tdel_theirs_doc).unwrap();
    assert!(
        tdel_pair.ours_resolved.contains("Alpha.swift")
            && tdel_pair.ours_resolved.contains("Beta.swift")
    );
    assert!(!tdel_pair.ours_resolved.contains("888888888888888888888801"));
    assert!(
        tdel_pair.theirs_resolved.contains("Alpha.swift")
            && tdel_pair.theirs_resolved.contains("Beta.swift")
    );
    let tdel_theirs_graph = PbxGraph::from_document(&tdel_theirs_doc).unwrap();
    assert_eq!(
        tdel_theirs_graph.native_targets().len(),
        1,
        "TDEL theirs side MUST cascade-revive XCBuildConfiguration -> XCConfigurationList -> PBXNativeTarget -> PBXProject.targets"
    );
    assert!(tdel_pair.theirs_resolved.contains("SWIFT_VERSION = 6.0;"));

    // --- FDEL (Rule 4): ours deletes DemoApp.swift + its PBXBuildFile; theirs modifies DemoApp.swift ---
    let fdel_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; fileEncoding = 4; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let fdel_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (1111111111111111111111AA, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let fdel_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; fileEncoding = 10; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let fdel_pair = resolve_pbxproj_conflict_sides(fdel_base, fdel_ours, fdel_theirs).unwrap();
    assert!(fdel_pair.ours_fallback.is_none() && fdel_pair.theirs_fallback.is_none());
    verify_pbxproj_integrity(&parse_pbxproj(&fdel_pair.ours_resolved).unwrap()).unwrap();
    let fdel_theirs_doc = parse_pbxproj(&fdel_pair.theirs_resolved).unwrap();
    verify_pbxproj_integrity(&fdel_theirs_doc).unwrap();
    assert!(
        fdel_pair.ours_resolved.contains("Alpha.swift")
            && fdel_pair.ours_resolved.contains("Beta.swift")
    );
    assert!(!fdel_pair.ours_resolved.contains("DemoApp.swift"));
    assert!(
        fdel_pair.theirs_resolved.contains("DemoApp.swift")
            && fdel_pair
                .theirs_resolved
                .contains("222222222222222222222201")
            && fdel_pair.theirs_resolved.contains("Alpha.swift")
            && fdel_pair.theirs_resolved.contains("Beta.swift"),
        "FDEL theirs side MUST cascade-revive DemoApp.swift's PBXBuildFile back into Sources:\n{}",
        fdel_pair.theirs_resolved
    );

    // --- X4 (Rule 4): ours deletes Shared sync root group; theirs edits its ExceptionSet ---
    let x4_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (AA1111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (AA1111111111111111111101,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
		AA1111111111111111111101 = {isa = PBXFileSystemSynchronizedRootGroup; exceptions = (AA4444444444444444444401,); path = Shared; sourceTree = "<group>"; };
		AA4444444444444444444401 = {isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = (Old.swift,); target = 888888888888888888888801; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x4_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (1111111111111111111111AA, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x4_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (AA1111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (AA1111111111111111111101,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
		AA1111111111111111111101 = {isa = PBXFileSystemSynchronizedRootGroup; exceptions = (AA4444444444444444444401,); path = Shared; sourceTree = "<group>"; };
		AA4444444444444444444401 = {isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = (Old.swift, Ignored.swift,); target = 888888888888888888888801; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x4_pair = resolve_pbxproj_conflict_sides(x4_base, x4_ours, x4_theirs).unwrap();
    assert!(x4_pair.ours_fallback.is_none() && x4_pair.theirs_fallback.is_none());
    verify_pbxproj_integrity(&parse_pbxproj(&x4_pair.ours_resolved).unwrap()).unwrap();
    verify_pbxproj_integrity(&parse_pbxproj(&x4_pair.theirs_resolved).unwrap()).unwrap();
    assert!(!x4_pair.ours_resolved.contains("AA4444444444444444444401"));
    assert!(x4_pair.theirs_resolved.contains("AA4444444444444444444401"));
    assert!(
        x4_pair.ours_resolved.contains("Alpha.swift")
            && x4_pair.ours_resolved.contains("Beta.swift")
    );
    assert!(
        x4_pair.theirs_resolved.contains("Alpha.swift")
            && x4_pair.theirs_resolved.contains("Beta.swift")
    );

    // --- X5 (Rule 4): ours deletes Sub.xcodeproj containerPortal; theirs links PBXReferenceProxy in Frameworks ---
    let x5_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111105 = {isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = Sub.xcodeproj; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111105, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444405 = {isa = PBXGroup; children = (CC5555555555555555555502,); name = Products; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXFrameworksBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; projectReferences = ({ ProductGroup = 444444444444444444444405; ProjectRef = 111111111111111111111105; },); targets = (888888888888888888888801,); };
		CC5555555555555555555501 = {isa = PBXContainerItemProxy; containerPortal = 111111111111111111111105; proxyType = 2; remoteGlobalIDString = EEEEEEEEEEEEEEEEEEEEEE01; remoteInfo = SubLib; };
		CC5555555555555555555502 = {isa = PBXReferenceProxy; fileType = archive.ar; path = libSub.a; remoteRef = CC5555555555555555555501; sourceTree = BUILT_PRODUCTS_DIR; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x5_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (1111111111111111111111AA, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXFrameworksBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x5_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111105 = {isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = Sub.xcodeproj; sourceTree = "<group>"; };
		222222222222222222222205 = {isa = PBXBuildFile; fileRef = CC5555555555555555555502; };
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111105, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444405 = {isa = PBXGroup; children = (CC5555555555555555555502,); name = Products; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXFrameworksBuildPhase; files = (222222222222222222222205,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; projectReferences = ({ ProductGroup = 444444444444444444444405; ProjectRef = 111111111111111111111105; },); targets = (888888888888888888888801,); };
		CC5555555555555555555501 = {isa = PBXContainerItemProxy; containerPortal = 111111111111111111111105; proxyType = 2; remoteGlobalIDString = EEEEEEEEEEEEEEEEEEEEEE01; remoteInfo = SubLib; };
		CC5555555555555555555502 = {isa = PBXReferenceProxy; fileType = archive.ar; path = libSub.a; remoteRef = CC5555555555555555555501; sourceTree = BUILT_PRODUCTS_DIR; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x5_pair = resolve_pbxproj_conflict_sides(x5_base, x5_ours, x5_theirs).unwrap();
    assert!(x5_pair.ours_fallback.is_none() && x5_pair.theirs_fallback.is_none());
    verify_pbxproj_integrity(&parse_pbxproj(&x5_pair.ours_resolved).unwrap()).unwrap();
    verify_pbxproj_integrity(&parse_pbxproj(&x5_pair.theirs_resolved).unwrap()).unwrap();
    assert!(
        !x5_pair.ours_resolved.contains("CC5555555555555555555502")
            && !x5_pair.ours_resolved.contains("222222222222222222222205")
            && x5_pair.ours_resolved.contains("Alpha.swift")
            && x5_pair.ours_resolved.contains("Beta.swift"),
        "X5 ours side must cascade-delete PBXReferenceProxy (never leave missing remoteRef) while keeping Alpha/Beta:\n{}",
        x5_pair.ours_resolved
    );
    assert!(
        x5_pair.theirs_resolved.contains("CC5555555555555555555502")
            && x5_pair.theirs_resolved.contains("CC5555555555555555555501")
            && x5_pair.theirs_resolved.contains("Alpha.swift")
            && x5_pair.theirs_resolved.contains("Beta.swift"),
        "X5 theirs side must keep full proxy chain and Alpha/Beta"
    );
}

#[test]
fn p1_09_real_oss_patterns_clean_merge_and_differential_verify() {
    // Representative patterns from all 5 real OSS projects (firefox w/ SwiftPM build-tool plugin
    // PBXTargetDependency.productRef, focus, icecubes, kickstarter w/ multiple empty PBXBuildFile
    // entries, wikipedia w/ empty PBXBuildFile + subgroups): adding 1 build setting + 1 file on
    // each branch MUST merge cleanly (exit 0 equivalent) with 0 dropped plugin deps or empty
    // PBXBuildFile artifacts.
    let render_case = |extra_objs: &str,
                       extra_children: &str,
                       extra_sources: &str,
                       extra_deps: &str,
                       extra_pkg_refs: &str,
                       extra_settings: &str| {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_objs}\t\t111111111111111111111101 = {{isa = PBXFileReference; path = App.swift; sourceTree = \"<group>\"; }};\n\t\t222222222222222222222201 = {{isa = PBXBuildFile; fileRef = 111111111111111111111101; }};\n\t\t333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = (111111111111111111111101, {extra_children}333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (222222222222222222222201, {extra_sources}); }};\n\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ {extra_settings}SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); dependencies = ({extra_deps}); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; packageReferences = ({extra_pkg_refs}); targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };

    struct OssPattern<'a> {
        label: &'a str,
        objs: &'a str,
        sources: &'a str,
        deps: &'a str,
        pkgs: &'a str,
        must_keep: &'a [&'a str],
    }

    let patterns = [
        OssPattern {
            label: "firefox_glean_productref_plugin",
            objs: "\t\t459F39E32A031D16008C3411 = {isa = XCRemoteSwiftPackageReference; repositoryURL = \"https://github.com/mozilla/glean-swift\"; requirement = { kind = upToNextMajorVersion; minimumVersion = 52.0.0; }; };\n\t\t459F39E42A031D16008C3411 = {isa = XCSwiftPackageProductDependency; package = 459F39E32A031D16008C3411; productName = \"plugin:GleanBuildPlugin\"; };\n\t\t459F39E52A031D16008C3411 = {isa = PBXTargetDependency; productRef = 459F39E42A031D16008C3411; };\n",
            sources: "",
            deps: "459F39E52A031D16008C3411, ",
            pkgs: "459F39E32A031D16008C3411, ",
            must_keep: &["459F39E52A031D16008C3411", "459F39E42A031D16008C3411"],
        },
        OssPattern {
            label: "focus_empty_buildfile",
            objs: "\t\tA89766DA1F57DCA9008183C5 = {isa = PBXBuildFile; };\n",
            sources: "A89766DA1F57DCA9008183C5, ",
            deps: "",
            pkgs: "",
            must_keep: &["A89766DA1F57DCA9008183C5"],
        },
        OssPattern {
            label: "icecubes_empty_buildfile_and_spm",
            objs: "\t\t9FAD858E29743F7400496AB1 = {isa = PBXBuildFile; };\n\t\t9FAD858F29743F7400496AB1 = {isa = XCRemoteSwiftPackageReference; repositoryURL = \"https://github.com/example/DesignSystem\"; requirement = { kind = branch; branch = main; }; };\n",
            sources: "9FAD858E29743F7400496AB1, ",
            deps: "",
            pkgs: "9FAD858F29743F7400496AB1, ",
            must_keep: &["9FAD858E29743F7400496AB1", "9FAD858F29743F7400496AB1"],
        },
        OssPattern {
            label: "kickstarter_multiple_empty_buildfiles",
            objs: "\t\t01483F222F0DDFF900A1D833 = {isa = PBXBuildFile; };\n\t\t015102AE1F1947CB0006C0FC = {isa = PBXBuildFile; };\n\t\t1965437428C811B000457EC6 = {isa = PBXBuildFile; };\n",
            sources: "01483F222F0DDFF900A1D833, 015102AE1F1947CB0006C0FC, 1965437428C811B000457EC6, ",
            deps: "",
            pkgs: "",
            must_keep: &[
                "01483F222F0DDFF900A1D833",
                "015102AE1F1947CB0006C0FC",
                "1965437428C811B000457EC6",
            ],
        },
        OssPattern {
            label: "wikipedia_empty_buildfiles_pair",
            objs: "\t\tD8CE25241E698E2400DAE2E0 = {isa = PBXBuildFile; };\n\t\tD8EC3E1B1E9BDA35006712EB = {isa = PBXBuildFile; };\n",
            sources: "D8CE25241E698E2400DAE2E0, D8EC3E1B1E9BDA35006712EB, ",
            deps: "",
            pkgs: "",
            must_keep: &["D8CE25241E698E2400DAE2E0", "D8EC3E1B1E9BDA35006712EB"],
        },
    ];

    for OssPattern {
        label,
        objs: pat_objs,
        sources: pat_sources,
        deps: pat_deps,
        pkgs: pat_pkgs,
        must_keep,
    } in patterns
    {
        let base = render_case(pat_objs, "", pat_sources, pat_deps, pat_pkgs, "");
        let ours_objs = format!(
            "{pat_objs}\t\tAA1111111111111111111101 = {{isa = PBXFileReference; path = OursNew.swift; sourceTree = \"<group>\"; }};\n\t\tAA2222222222222222222201 = {{isa = PBXBuildFile; fileRef = AA1111111111111111111101; }};\n"
        );
        let ours_sources = format!("{pat_sources}AA2222222222222222222201, ");
        let ours = render_case(
            &ours_objs,
            "AA1111111111111111111101, ",
            &ours_sources,
            pat_deps,
            pat_pkgs,
            "OURS_FLAG = YES; ",
        );

        let theirs_objs = format!(
            "{pat_objs}\t\tBB1111111111111111111102 = {{isa = PBXFileReference; path = TheirsNew.swift; sourceTree = \"<group>\"; }};\n\t\tBB2222222222222222222202 = {{isa = PBXBuildFile; fileRef = BB1111111111111111111102; }};\n"
        );
        let theirs_sources = format!("{pat_sources}BB2222222222222222222202, ");
        let theirs = render_case(
            &theirs_objs,
            "BB1111111111111111111102, ",
            &theirs_sources,
            pat_deps,
            pat_pkgs,
            "THEIRS_FLAG = YES; ",
        );

        let outcome = merge_pbxproj_3way(&base, &ours, &theirs)
            .unwrap_or_else(|e| panic!("{label}: clean merge must not error: {e}"));
        let res = outcome
            .into_clean()
            .unwrap_or_else(|| panic!("{label}: expected clean merge with 0 conflicts"));
        verify_pbxproj_integrity(&res.document)
            .unwrap_or_else(|v| panic!("{label}: merged doc must pass verify: {v:?}"));
        assert!(
            res.content.contains("OursNew.swift")
                && res.content.contains("TheirsNew.swift")
                && res.content.contains("OURS_FLAG = YES;")
                && res.content.contains("THEIRS_FLAG = YES;"),
            "{label}: merged output must keep both branches' files and settings:\n{}",
            res.content
        );
        for id in must_keep {
            assert!(
                res.content.contains(id),
                "{label}: merged output MUST preserve pre-existing object `{id}`:\n{}",
                res.content
            );
        }
    }

    // Differential integrity rule: a pre-existing unreachable object in base/ours/theirs MUST NOT
    // fail a clean merge, while a genuinely NEW violation introduced only in the merged doc MUST fail!
    let pre_orphan = "\t\tDDDDDDDDDDDDDDDDDDDDDD01 = {isa = XCBuildConfiguration; buildSettings = {}; name = LegacyOrphan; };\n";
    let diff_base = render_case(pre_orphan, "", "", "", "", "");
    let diff_ours = render_case(pre_orphan, "", "", "", "", "OURS_FLAG = YES; ");
    let diff_theirs = render_case(pre_orphan, "", "", "", "", "THEIRS_FLAG = YES; ");
    let diff_clean = merge_pbxproj_3way(&diff_base, &diff_ours, &diff_theirs)
        .expect("pre-existing unreachable object in inputs must not fail clean merge")
        .into_clean()
        .expect("expected clean merge with pre-existing input quirk");
    assert!(
        diff_clean.content.contains("OURS_FLAG = YES;")
            && diff_clean.content.contains("THEIRS_FLAG = YES;")
            && diff_clean.content.contains("DDDDDDDDDDDDDDDDDDDDDD01"),
        "pre-existing quirk must be preserved cleanly without failing merge"
    );

    let new_orphan = "\t\tDDDDDDDDDDDDDDDDDDDDDD01 = {isa = XCBuildConfiguration; buildSettings = {}; name = LegacyOrphan; };\n\t\tEEEEEEEEEEEEEEEEEEEEEE02 = {isa = XCBuildConfiguration; buildSettings = {}; name = BrandNewOrphan; };\n";
    let with_new_orphan = parse_pbxproj(&render_case(new_orphan, "", "", "", "", "")).unwrap();
    let base_parsed = parse_pbxproj(&diff_base).unwrap();
    let diff_err = verify_pbxproj_integrity_differential(&with_new_orphan, &[&base_parsed])
        .expect_err("genuinely new violation not in inputs MUST still fail differential verify");
    assert_eq!(diff_err.len(), 1);
    assert!(matches!(
        &diff_err[0],
        IntegrityViolation::UnreachableObject { id, .. } if id == "EEEEEEEEEEEEEEEEEEEEEE02"
    ));
}

#[test]
fn p1_09_mutation_guard_unreachable_cascade_ours_fallback_and_strict_upward_revive() {
    // 1. Mutation guard for unreachable-object cascade (`prune_deleted_references` Step 4):
    // ours deletes SyncGroup (4444...09) and adds Alpha.swift; theirs modifies SyncGroup by adding
    // an ExceptionSet (EE00...01) and cleanly adds Beta.swift.
    // On `ours` side: SyncGroup is deleted -> ExceptionSet becomes unreachable -> Step 4 MUST
    // cascade-prune ExceptionSet so `ours` does NOT fall back to verbatim `ours`!
    // Asserts `ours_fallback.is_none()`, BOTH Alpha.swift & Beta.swift present on `ours`, AND
    // `ours_pruned` explicitly names EE00...01 -> removing Step 4 immediately fails this test!
    let x4_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444409, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444409 = {isa = PBXFileSystemSynchronizedRootGroup; path = AppSources; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (444444444444444444444409,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x4_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (1111111111111111111111AA, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x4_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444409, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444409 = {isa = PBXFileSystemSynchronizedRootGroup; exceptions = (EE0000000000000000000001,); path = AppSources; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (444444444444444444444409,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
		EE0000000000000000000001 = {isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = (Ignored.swift,); target = 888888888888888888888801; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let x4_pair = resolve_pbxproj_conflict_sides(x4_base, x4_ours, x4_theirs).unwrap();
    assert!(
        x4_pair.ours_fallback.is_none(),
        "unreachable cascade MUST keep ours merged (NOT fall back to verbatim ours!): {:?}",
        x4_pair.ours_fallback
    );
    assert!(
        x4_pair.ours_resolved.contains("Alpha.swift")
            && x4_pair.ours_resolved.contains("Beta.swift")
            && !x4_pair.ours_resolved.contains("EE0000000000000000000001")
            && !x4_pair.ours_resolved.contains("fileSystemSynchronizedGroups"),
        "ours side must merge Beta.swift, cascade-prune unreachable ExceptionSet, and drop empty sync groups:\n{}",
        x4_pair.ours_resolved
    );
    assert!(
        x4_pair
            .ours_pruned
            .iter()
            .any(|p| p.contains("EE0000000000000000000001")),
        "ours_pruned must name pruned unreachable ExceptionSet, got: {:?}",
        x4_pair.ours_pruned
    );
    assert!(
        x4_pair
            .theirs_revived
            .iter()
            .any(|r| r.contains("444444444444444444444409")),
        "theirs_revived must report revived SyncGroup, got: {:?}",
        x4_pair.theirs_revived
    );

    // 2. Mutation guard for `ours`-side fallback branch (`resolve_pbxproj_conflict_sides`):
    // theirs cleanly deletes Debug + modifies Release + adds Beta.swift; ours deletes Release
    // (leaving Debug) + adds Alpha.swift. Merging theirs's Debug deletion into ours's Release
    // deletion empties XCConfigurationList on `ours` ONLY -> ONLY `ours` falls back to verbatim
    // `ours` with `dropped_other_side_changes` listing Beta.swift, while `theirs` stays merged!
    let fb_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let fb_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 1111111111111111111111AA, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let fb_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.9; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let fb_pair = resolve_pbxproj_conflict_sides(fb_base, fb_ours, fb_theirs).unwrap();
    let ours_fb = fb_pair
        .ours_fallback
        .as_ref()
        .expect("ours side MUST trigger fallback when merging theirs's Debug deletion empties XCConfigurationList");
    assert_eq!(ours_fb.side, "ours");
    assert!(
        ours_fb
            .dropped_other_side_changes
            .iter()
            .any(|c| c.contains("Beta.swift")),
        "ours fallback must enumerate dropped Beta.swift, got: {:?}",
        ours_fb.dropped_other_side_changes
    );
    assert!(
        fb_pair.theirs_fallback.is_none(),
        "theirs side must stay merged without fallback: {:?}",
        fb_pair.theirs_fallback
    );
    assert!(
        fb_pair.ours_resolved.contains("Alpha.swift")
            && fb_pair.ours_resolved.contains("Debug")
            && !fb_pair.ours_resolved.contains("Beta.swift")
    );
    assert!(
        fb_pair.theirs_resolved.contains("Alpha.swift")
            && fb_pair.theirs_resolved.contains("Beta.swift")
            && fb_pair.theirs_resolved.contains("Release")
    );

    // 3. Strict upward-only revival guard (`GDEL/theirs` MUST NOT revive ours's clean deletion of
    // DemoApp.swift when theirs only added NewFile.swift to App group!).
    let gdel_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444402 = {isa = PBXGroup; children = (111111111111111111111101,); path = App; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		111111111111111111111199 = {isa = PBXFileReference; path = NewFile.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		222222222222222222222299 = {isa = PBXBuildFile; fileRef = 111111111111111111111199; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444402 = {isa = PBXGroup; children = (111111111111111111111101, 111111111111111111111199,); path = App; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201, 222222222222222222222299,); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let gdel_pair = resolve_pbxproj_conflict_sides(gdel_base, gdel_ours, gdel_theirs).unwrap();
    assert!(gdel_pair.ours_fallback.is_none() && gdel_pair.theirs_fallback.is_none());
    verify_pbxproj_integrity(&parse_pbxproj(&gdel_pair.theirs_resolved).unwrap()).unwrap();
    assert!(
        gdel_pair.theirs_resolved.contains("NewFile.swift")
            && !gdel_pair.theirs_resolved.contains("DemoApp.swift")
            && !gdel_pair.theirs_resolved.contains("222222222222222222222201"),
        "GDEL theirs side MUST keep NewFile.swift and MUST NOT revive ours's clean deletion of DemoApp.swift:\n{}",
        gdel_pair.theirs_resolved
    );
    assert!(
        gdel_pair
            .theirs_revived
            .iter()
            .any(|r| r.contains("444444444444444444444402")),
        "GDEL theirs_revived must report revived App group, got: {:?}",
        gdel_pair.theirs_revived
    );

    // 4. Mutation guard for `isa` mandatory-ref cascade (`object_violates_mandatory_refs`):
    // Keep `Products` group (4444...05) ALIVE in BOTH ours and theirs so `PBXReferenceProxy`
    // (CC55...02) stays reachable from rootObject! When ours deletes `PBXContainerItemProxy`
    // (CC55...01), ONLY Step 1 (`isa` mandatory-ref cascade on PBXReferenceProxy.remoteRef) can
    // prune CC55...02 without falling back to verbatim ours!
    let mand_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111105 = {isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = Sub.xcodeproj; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111105, 444444444444444444444405, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444405 = {isa = PBXGroup; children = (); name = Products; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXFrameworksBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; projectReferences = ({ ProductGroup = 444444444444444444444405; ProjectRef = 111111111111111111111105; },); targets = (888888888888888888888801,); };
		CC5555555555555555555501 = {isa = PBXContainerItemProxy; containerPortal = 111111111111111111111105; proxyType = 2; remoteGlobalIDString = EEEEEEEEEEEEEEEEEEEEEE01; remoteInfo = SubLib; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let mand_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111105 = {isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = Sub.xcodeproj; sourceTree = "<group>"; };
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111105, 1111111111111111111111AA, 444444444444444444444405, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444405 = {isa = PBXGroup; children = (); name = Products; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXFrameworksBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; projectReferences = ({ ProductGroup = 444444444444444444444405; ProjectRef = 111111111111111111111105; },); targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let mand_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111105 = {isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = Sub.xcodeproj; sourceTree = "<group>"; };
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111105, 2222222222222222222222BB, 444444444444444444444405, 333333333333333333333301,); sourceTree = "<group>"; };
		444444444444444444444405 = {isa = PBXGroup; children = (CC5555555555555555555502,); name = Products; sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXFrameworksBuildPhase; files = (); };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; projectReferences = ({ ProductGroup = 444444444444444444444405; ProjectRef = 111111111111111111111105; },); targets = (888888888888888888888801,); };
		CC5555555555555555555501 = {isa = PBXContainerItemProxy; containerPortal = 111111111111111111111105; proxyType = 2; remoteGlobalIDString = EEEEEEEEEEEEEEEEEEEEEE01; remoteInfo = SubLib; };
		CC5555555555555555555502 = {isa = PBXReferenceProxy; fileType = archive.ar; path = libSub.a; remoteRef = CC5555555555555555555501; sourceTree = BUILT_PRODUCTS_DIR; };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let mand_pair = resolve_pbxproj_conflict_sides(mand_base, mand_ours, mand_theirs).unwrap();
    assert!(
        mand_pair.ours_fallback.is_none(),
        "isa mandatory-ref cascade MUST prune PBXReferenceProxy (not fall back to verbatim ours!): {:?}",
        mand_pair.ours_fallback
    );
    assert!(
        mand_pair.ours_resolved.contains("Alpha.swift")
            && mand_pair.ours_resolved.contains("Beta.swift")
            && !mand_pair.ours_resolved.contains("CC5555555555555555555502"),
        "ours side must prune reachable PBXReferenceProxy with deleted remoteRef while keeping Alpha/Beta:\n{}",
        mand_pair.ours_resolved
    );
    assert!(
        mand_pair
            .ours_pruned
            .iter()
            .any(|p| p.contains("CC5555555555555555555502")),
        "ours_pruned must name pruned PBXReferenceProxy, got: {:?}",
        mand_pair.ours_pruned
    );
}

#[test]
fn p1_09_errpath_and_tdel_complete_target_revival() {
    // 1. Required #1 (`errpath/`): ours deletes Release + sets OURS_SETTING, theirs deletes Debug
    // + sets THEIRS_SETTING. Neither side deletes PBXNativeTarget `Demo`; empty XCConfigurationList
    // NEVER cascades upward; both sides fall back to valid verbatim branch files keeping `Demo`.
    let ep_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = Demo; productName = Demo; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let ep_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { OURS_SETTING = YES; SDKROOT = iphoneos; }; name = Debug; };
		777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = Demo; productName = Demo; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let ep_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; THEIRS_SETTING = YES; }; name = Debug; };
		777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };
		666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Release; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = Demo; productName = Demo; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let ep_outcome = merge_pbxproj_3way(ep_base, ep_ours, ep_theirs).unwrap();
    assert!(
        !ep_outcome.is_clean(),
        "disjoint config deletions emptying XCConfigurationList MUST conflict, not clean merge"
    );
    let ep_pair = resolve_pbxproj_conflict_sides(ep_base, ep_ours, ep_theirs).unwrap();
    assert!(
        ep_pair.ours_fallback.is_some() && ep_pair.theirs_fallback.is_some(),
        "both sides must fall back to verbatim valid files rather than deleting target Demo"
    );
    assert!(
        ep_pair.ours_resolved.contains("PBXNativeTarget")
            && ep_pair.ours_resolved.contains("888888888888888888888801")
            && ep_pair.ours_resolved.contains("666666666666666666666601"),
        "errpath ours side MUST preserve Demo target and Debug config"
    );
    assert!(
        ep_pair.theirs_resolved.contains("PBXNativeTarget")
            && ep_pair.theirs_resolved.contains("888888888888888888888801")
            && ep_pair.theirs_resolved.contains("666666666666666666666602"),
        "errpath theirs side MUST preserve Demo target and Release config"
    );
    verify_pbxproj_integrity(&parse_pbxproj(&ep_pair.ours_resolved).unwrap()).unwrap();
    verify_pbxproj_integrity(&parse_pbxproj(&ep_pair.theirs_resolved).unwrap()).unwrap();

    // 2. Required #2 (`TDEL/theirs`): reviving PBXNativeTarget `Demo` MUST restore its own
    // productReference (`Demo.app`), buildPhases (`Run Script` + `Sources` with `DemoApp.swift`),
    // AND both `Debug` & `Release` buildConfigurations — NOT an empty shell target!
    let tdel_base = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		555555555555555555555502 = {isa = PBXShellScriptBuildPhase; files = (); name = "Run Script"; shellPath = /bin/sh; shellScript = "echo ok"; };
		666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555502, 555555555555555555555501,); name = Demo; productName = Demo; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let tdel_ours = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = "<group>"; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 1111111111111111111111AA,); sourceTree = "<group>"; };
		666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let tdel_theirs = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXFileReference; path = DemoApp.swift; sourceTree = "<group>"; };
		222222222222222222222201 = {isa = PBXBuildFile; fileRef = 111111111111111111111101; };
		2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = "<group>"; };
		333333333333333333333301 = {isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = "<group>"; };
		555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (222222222222222222222201,); };
		555555555555555555555502 = {isa = PBXShellScriptBuildPhase; files = (); name = "Run Script"; shellPath = /bin/sh; shellScript = "echo ok"; };
		666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };
		666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 6.0; }; name = Debug; };
		666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };
		777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };
		888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555502, 555555555555555555555501,); name = Demo; productName = Demo; productReference = 333333333333333333333301; };
		999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };
	};
	rootObject = 999999999999999999999901;
}
"#;
    let tdel_pair = resolve_pbxproj_conflict_sides(tdel_base, tdel_ours, tdel_theirs).unwrap();
    assert!(
        tdel_pair.theirs_fallback.is_none(),
        "TDEL theirs must revive complete target cleanly without fallback: {:?}",
        tdel_pair.theirs_fallback
    );
    let tdel_doc = parse_pbxproj(&tdel_pair.theirs_resolved).unwrap();
    verify_pbxproj_integrity(&tdel_doc).unwrap();
    assert!(
        tdel_pair.theirs_resolved.contains("productReference = 333333333333333333333301")
            && tdel_pair.theirs_resolved.contains("555555555555555555555501")
            && tdel_pair.theirs_resolved.contains("555555555555555555555502")
            && tdel_pair.theirs_resolved.contains("222222222222222222222201")
            && tdel_pair.theirs_resolved.contains("666666666666666666666601")
            && tdel_pair.theirs_resolved.contains("666666666666666666666602")
            && tdel_pair.theirs_resolved.contains("SWIFT_VERSION = 6.0;")
            && tdel_pair.theirs_resolved.contains("Alpha.swift")
            && tdel_pair.theirs_resolved.contains("Beta.swift"),
        "TDEL theirs side MUST restore productReference, ALL buildPhases (incl. Sources + PBXBuildFile), AND Debug+Release configs:\n{}",
        tdel_pair.theirs_resolved
    );
}

// ---------------------------------------------------------------------------
// 5. Proptest Suites (bounded: cases = 32, max_shrink_iters = 64, failure_persistence = None)
// ---------------------------------------------------------------------------

fn arb_pbx_string() -> impl Strategy<Value = String> {
    prop_oneof![
        "[A-Za-z0-9_./-]{1,16}",
        Just(String::new()),
        Just("<group>".to_string()),
        Just("$(TARGET_NAME)".to_string()),
        Just("line1\nline2\t\"quoted\"\\slash".to_string()),
        Just("foo/*not a comment*/bar//baz".to_string()),
        Just("中文🚀Swift".to_string()),
    ]
}

fn arb_pbx_leaf_value() -> impl Strategy<Value = PbxValue> {
    prop_oneof![
        arb_pbx_string().prop_map(PbxValue::String),
        prop::collection::vec(any::<u8>(), 0..8).prop_map(PbxValue::Data),
    ]
}

fn arb_pbx_value() -> impl Strategy<Value = PbxValue> {
    arb_pbx_leaf_value().prop_recursive(2, 16, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(|vals| {
                PbxValue::Array(vals.into_iter().map(|v| ArrayItem::new(v, None)).collect())
            }),
            prop::collection::btree_map("[A-Za-z_][A-Za-z0-9_]{0,10}", inner, 0..4).prop_map(
                |map| {
                    PbxValue::Dict(map.into_iter().map(|(k, v)| DictEntry::new(k, v)).collect())
                }
            ),
        ]
    })
}

fn arb_pbx_document() -> impl Strategy<Value = PbxDocument> {
    prop::collection::btree_map("[A-F0-9]{24}", arb_pbx_value(), 1..5).prop_map(|raw_objs| {
        let mut objects = Vec::new();
        let mut first_id = String::new();
        for (idx, (id, extra_val)) in raw_objs.into_iter().enumerate() {
            if idx == 0 {
                first_id = id.clone();
            }
            let isa = if idx == 0 { "PBXProject" } else { "PBXGroup" };
            let fields = vec![
                DictEntry::string("isa", isa),
                DictEntry::new("payload", extra_val),
            ];
            objects.push(DictEntry::new(id, PbxValue::Dict(fields)));
        }
        PbxDocument::new(vec![
            DictEntry::string("archiveVersion", "1"),
            DictEntry::new("classes", PbxValue::Dict(Vec::new())),
            DictEntry::string("objectVersion", "56"),
            DictEntry::new("objects", PbxValue::Dict(objects)),
            DictEntry::string("rootObject", first_id),
        ])
    })
}

type BranchOps = (Vec<(String, String, String)>, Vec<(String, String)>, bool);

fn arb_branch_ops() -> impl Strategy<Value = BranchOps> {
    let file_adds = prop::collection::vec(
        (
            "[A-F0-9]{24}",
            "[A-F0-9]{24}",
            prop_oneof![
                Just("FeatureA.swift".to_string()),
                Just("FeatureB.swift".to_string()),
                Just("FeatureC.swift".to_string()),
                Just("SharedUtil.swift".to_string()),
            ],
        ),
        0..3,
    );
    let setting_adds = prop::collection::vec(
        (
            prop_oneof![
                Just("CUSTOM_FLAG_A".to_string()),
                Just("CUSTOM_FLAG_B".to_string()),
                Just("CUSTOM_FLAG_C".to_string()),
            ],
            prop_oneof![Just("YES".to_string()), Just("NO".to_string())],
        ),
        0..3,
    );
    (file_adds, setting_adds, any::<bool>())
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_pbxproj_parse_serialize_parse_structural_equivalence(doc in arb_pbx_document()) {
        let serialized_1 = serialize_pbxproj(&doc);
        let parsed_1 = parse_pbxproj(&serialized_1).expect("serialized pbxproj must parse");
        prop_assert!(doc.structurally_eq(&parsed_1));
        let serialized_2 = serialize_pbxproj(&parsed_1);
        prop_assert_eq!(serialized_1, serialized_2, "serialization must be idempotent");
    }

    #[test]
    fn prop_pbxproj_3way_merge_is_commutative(
        ops_a in arb_branch_ops(),
        ops_b in arb_branch_ops(),
    ) {
        let base = FixtureBuilder::base().render();

        let build_branch = |(files, settings, delete_legacy): &BranchOps| {
            let mut b = FixtureBuilder::base();
            let mut seen_paths = BTreeSet::from(["main.swift".to_string(), "Legacy.swift".to_string()]);
            let mut seen_ids = BTreeSet::from([
                "111111111111111111111101".to_string(),
                "111111111111111111111102".to_string(),
                "222222222222222222222201".to_string(),
                "222222222222222222222202".to_string(),
                "333333333333333333333301".to_string(),
                "444444444444444444444401".to_string(),
                "444444444444444444444402".to_string(),
                "444444444444444444444403".to_string(),
                "555555555555555555555501".to_string(),
                "555555555555555555555502".to_string(),
                "666666666666666666666601".to_string(),
                "666666666666666666666602".to_string(),
                "666666666666666666666603".to_string(),
                "666666666666666666666604".to_string(),
                "777777777777777777777701".to_string(),
                "999999999999999999999901".to_string(),
            ]);
            for (fid, bid, path) in files {
                if fid != bid && seen_ids.insert(fid.clone()) && seen_ids.insert(bid.clone()) && seen_paths.insert(path.clone()) {
                    b.add_file(fid, bid, path, None);
                }
            }
            for (k, v) in settings {
                b.set_debug_setting(k, PbxValue::String(v.clone()));
            }
            if *delete_legacy {
                b.remove_file_by_path("Legacy.swift");
            }
            b.render()
        };

        let branch_a = build_branch(&ops_a);
        let branch_b = build_branch(&ops_b);

        let ab = merge_pbxproj_3way(&base, &branch_a, &branch_b).expect("merge(base, A, B)");
        let ba = merge_pbxproj_3way(&base, &branch_b, &branch_a).expect("merge(base, B, A)");

        match (ab, ba) {
            (MergeOutcome::Clean(res_ab), MergeOutcome::Clean(res_ba)) => {
                prop_assert_eq!(&res_ab.content, &res_ba.content);
                prop_assert_eq!(&res_ab.stats, &res_ba.stats);
                prop_assert!(verify_pbxproj_integrity(&res_ab.document).is_ok());
            }
            (MergeOutcome::Conflict(c_ab), MergeOutcome::Conflict(c_ba)) => {
                let sig_ab: Vec<_> = c_ab.iter().map(|c| (&c.kind, &c.subject, &c.field)).collect();
                let sig_ba: Vec<_> = c_ba.iter().map(|c| (&c.kind, &c.subject, &c.field)).collect();
                prop_assert_eq!(sig_ab, sig_ba);
            }
            (left, right) => {
                prop_assert!(false, "asymmetric merge outcome: {:?} vs {:?}", left, right);
            }
        }
    }

    #[test]
    fn prop_xcstrings_3way_merge_is_commutative(
        a_entries in prop::collection::btree_map("[a-z]{1,6}", prop::collection::btree_map(prop_oneof![Just("en"), Just("fr"), Just("ja")], "[a-zA-Z0-9 ]{1,12}", 1..3), 0..4),
        b_entries in prop::collection::btree_map("[a-z]{1,6}", prop::collection::btree_map(prop_oneof![Just("en"), Just("fr"), Just("ja")], "[a-zA-Z0-9 ]{1,12}", 1..3), 0..4),
    ) {
        let base = r#"{"sourceLanguage":"en","strings":{"base_key":{"localizations":{"en":{"stringUnit":{"state":"translated","value":"Base"}}}}},"version":"1.0"}"#;
        let render = |entries: &std::collections::BTreeMap<String, std::collections::BTreeMap<&str, String>>| {
            let mut strings = serde_json::Map::new();
            strings.insert(
                "base_key".to_string(),
                serde_json::json!({"localizations":{"en":{"stringUnit":{"state":"translated","value":"Base"}}}}),
            );
            for (k, locs) in entries {
                let mut lmap = serde_json::Map::new();
                for (loc, val) in locs {
                    lmap.insert((*loc).to_string(), serde_json::json!({"stringUnit":{"state":"translated","value":val}}));
                }
                strings.insert(k.clone(), serde_json::json!({"localizations": lmap}));
            }
            serde_json::to_string(&serde_json::json!({
                "sourceLanguage": "en",
                "strings": strings,
                "version": "1.0"
            })).unwrap()
        };

        let ours = render(&a_entries);
        let theirs = render(&b_entries);
        let ab = merge_xcstrings_3way(base, &ours, &theirs).unwrap();
        let ba = merge_xcstrings_3way(base, &theirs, &ours).unwrap();

        match (ab, ba) {
            (XcstringsMergeOutcome::Clean(r1), XcstringsMergeOutcome::Clean(r2)) => {
                prop_assert_eq!(r1.content, r2.content);
            }
            (XcstringsMergeOutcome::Conflict(c1), XcstringsMergeOutcome::Conflict(c2)) => {
                let s1: Vec<_> = c1.iter().map(|c| (&c.kind, &c.string_key, &c.locale)).collect();
                let s2: Vec<_> = c2.iter().map(|c| (&c.kind, &c.string_key, &c.locale)).collect();
                prop_assert_eq!(s1, s2);
            }
            (l, r) => prop_assert!(false, "asymmetric xcstrings outcome: {:?} vs {:?}", l, r),
        }
    }
}
