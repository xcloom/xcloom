use super::*;
use std::fs;

#[test]
fn ignores_orphan_libpods_file_ref_and_detects_active_cocoapods_integration() {
    // Mirrors FLEXample-SPM.xcodeproj: orphan PBXFileReference for libPods-FLEXample.a in a
    // group, zero PBXBuildFile referencing it, zero Pods xcconfig, zero [CP] script phases.
    let spm_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {
		BBD699DDBAC5A16D8CFD39AC /* libPods-FLEXample.a */ = {isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-FLEXample.a"; sourceTree = BUILT_PRODUCTS_DIR; };
		GRP = {
			isa = PBXGroup;
			children = (
				BBD699DDBAC5A16D8CFD39AC /* libPods-FLEXample.a */,
			);
		};
		C35F0EF2 /* XCRemoteSwiftPackageReference "Reflex" */ = {
			isa = XCRemoteSwiftPackageReference;
		};
	};
	rootObject = ROOT;
}
"#;
    assert!(!openstep_pbxproj_integrates_cocoapods(spm_pbx).unwrap());

    // Active PBXBuildFile linking libPods-FLEXample.a -> true.
    let with_build_file = spm_pbx.replace(
            "\t};\n\trootObject = ROOT;",
            "\t\tA9D70EC6 = {isa = PBXBuildFile; fileRef = BBD699DDBAC5A16D8CFD39AC /* libPods-FLEXample.a */; };\n\t};\n\trootObject = ROOT;",
        );
    assert!(openstep_pbxproj_integrates_cocoapods(&with_build_file).unwrap());

    // Active Pods xcconfig baseConfigurationReference -> true.
    let with_xcconfig = r#"// !$*UTF8*$!
{
	objects = {
		92E1E1EE /* Pods-App.debug.xcconfig */ = {isa = PBXFileReference; name = "Pods-App.debug.xcconfig"; path = "Target Support Files/Pods-App/Pods-App.debug.xcconfig"; sourceTree = "<group>"; };
		CFG = {
			isa = XCBuildConfiguration;
			baseConfigurationReference = 92E1E1EE /* Pods-App.debug.xcconfig */;
			name = Debug;
		};
	};
}
"#;
    assert!(openstep_pbxproj_integrates_cocoapods(with_xcconfig).unwrap());

    // Active [CP] script build phase -> true.
    let with_cp_phase = r#"// !$*UTF8*$!
{
	objects = {
		FC7B42D1 = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Check Pods Manifest.lock";
			shellScript = "echo ok";
		};
	};
}
"#;
    assert!(openstep_pbxproj_integrates_cocoapods(with_cp_phase).unwrap());
}

#[test]
fn handles_openstep_multiline_strings_comments_hyphenated_ids_and_quoted_comment_tokens() {
    // Multi-line block comment & multi-line string containing `}` and `= {` must not break
    // state, hyphenated/dotted IDs (`F-PODS-1`, `cfg.debug.1`) and next-line `{` must parse,
    // and `/* ... */` inside a quoted path must not be stripped.
    let tricky = r#"// !$*UTF8*$!
{
	objects = {
		/* Multi-line comment with fake closing braces:
		   };
		   FAKE = { isa = PBXShellScriptBuildPhase; name = "[CP] Fake"; };
		*/
		"PH-USER-1" =
		{
			"isa" = "PBXShellScriptBuildPhase";
			"name" = "Run Lint";
			"shellScript" = "echo 'hello\n};\nPODS_ROOT\n'";
		};
		F-PODS-1
		=
		{
			isa = PBXFileReference;
			path = "a/*not-a-comment*/Target Support Files/Pods-App/Pods-App.debug.xcconfig";
		};
		cfg.debug.1 =
		{
			isa = XCBuildConfiguration;
			baseConfigurationReference = F-PODS-1;
			name = Debug;
		};
	};
}
"#;
    assert!(openstep_pbxproj_integrates_cocoapods(tricky).unwrap());

    // Same file without the Pods xcconfig reference (only fake PODS_ROOT inside shellScript
    // string and fake [CP] inside multi-line block comment) must return false!
    let clean = r#"// !$*UTF8*$!
{
	objects = {
		/* Multi-line comment:
		   };
		   FAKE = { isa = PBXShellScriptBuildPhase; name = "[CP] Fake"; };
		*/
		"PH-USER-1" =
		{
			"isa" = "PBXShellScriptBuildPhase";
			"name" = "Run Lint";
			"shellScript" = "echo 'hello\n};\nPODS_ROOT\n'";
		};
		F-OTHER-1 = { isa = PBXFileReference; path = "App.swift"; };
	};
}
"#;
    assert!(!openstep_pbxproj_integrates_cocoapods(clean).unwrap());
}

#[test]
fn parses_podfile_explicit_projects_skips_ruby_begin_end_and_rejects_interpolation() {
    let podfile = r#"
platform :ios, '13.0'
# project 'CommentedOut'
=begin
project 'InsideBlockComment'
=end
target 'FLEXample' do
  project 'FLEXample-Cocoapods'
  project("Nested/SubApp.xcodeproj")
  pod 'FLEX', :path => '../'
end
"#;
    assert_eq!(
        parse_podfile_explicit_projects_str(podfile),
        vec!["FLEXample-Cocoapods".to_string(), "SubApp".to_string()]
    );
    assert!(
        parse_podfile_explicit_projects_str("platform :ios, '17.0'\ntarget 'App' do\nend\n")
            .is_empty()
    );
    // Ruby string interpolation fails closed (returns empty so exemption never triggers).
    assert!(parse_podfile_explicit_projects_str(
        "platform :ios, '17.0'\nproject \"#{ENV['APP_PROJ']}\"\n"
    )
    .is_empty());
    // Dynamic Ruby variable fails closed.
    assert!(
        parse_podfile_explicit_projects_str("platform :ios, '17.0'\nproject app_proj\n").is_empty()
    );
}

#[test]
fn handles_multiline_openstep_file_ref_and_build_file_with_nested_settings() {
    let multiline_linked = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {
		F_POD = {
			isa = PBXFileReference;
			explicitFileType = archive.ar;
			path = "libPods-MyApp.a";
			sourceTree = BUILT_PRODUCTS_DIR;
		};
		BF_POD = {
			isa = PBXBuildFile;
			fileRef = F_POD /* libPods-MyApp.a */;
			settings = {
				ATTRIBUTES = (Weak, );
			};
		};
	};
	rootObject = ROOT;
}
"#;
    assert!(openstep_pbxproj_integrates_cocoapods(multiline_linked).unwrap());

    let multiline_orphan = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {
		F_POD = {
			isa = PBXFileReference;
			explicitFileType = archive.ar;
			path = "libPods-MyApp.a";
			sourceTree = BUILT_PRODUCTS_DIR;
		};
	};
	rootObject = ROOT;
}
"#;
    assert!(!openstep_pbxproj_integrates_cocoapods(multiline_orphan).unwrap());
}

#[test]
fn xml_plist_pbxproj_and_symlink_rejection() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("XmlApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>objects</key><dict>
  <key>P1</key><dict>
    <key>isa</key><string>PBXShellScriptBuildPhase</string>
    <key>name</key><string>[CP] Embed Pods Frameworks</string>
  </dict>
</dict>
</dict></plist>"#;
    fs::write(xp.join("project.pbxproj"), xml).unwrap();
    assert!(xcodeproj_integrates_cocoapods(&xp).unwrap());

    #[cfg(unix)]
    {
        let link_xp = td.path().join("LinkApp.xcodeproj");
        fs::create_dir_all(&link_xp).unwrap();
        std::os::unix::fs::symlink(xp.join("project.pbxproj"), link_xp.join("project.pbxproj"))
            .unwrap();
        assert!(xcodeproj_integrates_cocoapods(&link_xp).is_err());
    }
}

#[test]
fn openstep_lexer_handles_utf8_escapes_lossy_bytes_eof_and_block_comment_before_rbrace() {
    // Multi-byte UTF-8 escaped sequences inside quoted string must never panic on char boundary.
    let utf8_esc = r#"// !$*UTF8*$!
{
	objects = {
		P1 = {
			isa = PBXShellScriptBuildPhase;
			name = "Run Script";
			shellScript = "echo \é \中";
		};
		P2 = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Embed Pods Frameworks";
		};
	};
}"#;
    assert!(openstep_pbxproj_integrates_cocoapods(utf8_esc).unwrap());

    // Invalid UTF-8 bytes decoded via String::from_utf8_lossy (`\` followed by U+FFFD) must not panic.
    let lossy_raw =
        b"{ objects = { P1 = { isa = PBXShellScriptBuildPhase; shellScript = \"\\\xff\"; }; }; }";
    let lossy_text = String::from_utf8_lossy(lossy_raw);
    assert!(!openstep_pbxproj_integrates_cocoapods(&lossy_text).unwrap());

    // Trailing lone backslash at EOF and unclosed string with escape must not panic.
    assert!(
        !openstep_pbxproj_integrates_cocoapods("{ objects = { P1 = { shellScript = \"abc\\")
            .unwrap()
    );
    assert!(
        !openstep_pbxproj_integrates_cocoapods("{ objects = { P1 = { shellScript = \"abc\\n")
            .unwrap()
    );

    // `/* end */}` immediately before EOF without trailing newline must preserve `}`.
    let mut lex = OpenStepLexer::new("{ /* end */}");
    assert_eq!(lex.next_token(), Some(OpenStepTok::LBrace));
    assert_eq!(lex.next_token(), Some(OpenStepTok::RBrace));
    assert_eq!(lex.next_token(), None);

    // Same EOF block comment immediately before closing `}` inside an actual pbxproj object.
    let eof_comment_pbx =
            "{ objects = { P1 = { isa = PBXShellScriptBuildPhase; name = \"[CP] Check\"; /* end */}; }; }";
    assert!(openstep_pbxproj_integrates_cocoapods(eof_comment_pbx).unwrap());
}

#[test]
fn excessive_openstep_nesting_depth_fails_closed() {
    let open = "{ ".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
    let close = " }".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
    let deep_top = format!(
            "{{ junk = {open}a = 1;{close}; objects = {{ P1 = {{ isa = PBXShellScriptBuildPhase; name = \"[CP] Pods\"; }}; }}; }}"
        );
    let err = openstep_pbxproj_integrates_cocoapods(&deep_top)
        .expect_err("deeply nested OpenStep value must fail closed instead of returning Ok(false)");
    assert!(
        err.to_string().contains("maximum nesting depth"),
        "unexpected error: {err}"
    );

    let arr_open = "( ".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
    let arr_close = " )".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
    let deep_arr = format!(
            "{{ objects = {{ C1 = {{ isa = XCBuildConfiguration; buildSettings = {{ FOO = {arr_open}bar{arr_close}; }}; }}; }}; }}"
        );
    assert!(
        openstep_pbxproj_integrates_cocoapods(&deep_arr).is_err(),
        "deeply nested buildSettings array must fail closed"
    );
}

#[test]
fn extract_pbx_object_body_skips_block_and_line_comments_strings_and_nested_braces() {
    // 1. Block comment containing `}` (and `{` and `"`) must not prematurely close the object.
    let with_block_comment =
        "isa = PBXBuildFile; fileRef = X /* a}b.swift */; note = 1 /* { \" */; }; trailing = 2;";
    assert_eq!(
        extract_pbx_object_body(with_block_comment),
        "isa = PBXBuildFile; fileRef = X /* a}b.swift */; note = 1 /* { \" */; "
    );

    // 2. Block comment immediately before closing `}` (`/* end */}`) and empty `/**/`.
    assert_eq!(
        extract_pbx_object_body("a = 1; /**/ /* end */}tail"),
        "a = 1; /**/ /* end */"
    );

    // 3. `/*/` is an unterminated block comment (not closed by the first `*`), so the `}` is
    //    still inside the comment and the full slice is returned.
    assert_eq!(extract_pbx_object_body("a = 1; /*/ }"), "a = 1; /*/ }");

    // 4. Line comment containing `}` or `{` or `"` must be skipped until newline.
    let with_line_comment =
        "isa = PBXFileReference;\n// } { \" ignored\npath = App.swift; }; after";
    assert_eq!(
        extract_pbx_object_body(with_line_comment),
        "isa = PBXFileReference;\n// } { \" ignored\npath = App.swift; "
    );

    // 5. Quoted strings containing `}`, `\"`, `\\`, and comment tokens (`/*`, `//`).
    let with_quotes =
        r#"name = "a}b"; escaped = "x\" } y"; slash = "tail\\"; fake = "/* } //"; }; rest"#;
    assert_eq!(
        extract_pbx_object_body(with_quotes),
        r#"name = "a}b"; escaped = "x\" } y"; slash = "tail\\"; fake = "/* } //"; "#
    );

    // 6. Nested `{ ... }` dicts with comments and quotes inside them.
    let nested = r#"isa = XCBuildConfiguration; buildSettings = { A = "x}y"; B = 1 /* } */; SUB = { K = V; }; }; name = Debug; }; next = {}"#;
    assert_eq!(
        extract_pbx_object_body(nested),
        r#"isa = XCBuildConfiguration; buildSettings = { A = "x}y"; B = 1 /* } */; SUB = { K = V; }; }; name = Debug; "#
    );

    // 7. Unterminated object body returns the full slice unchanged.
    assert_eq!(
        extract_pbx_object_body("isa = PBXGroup; /* unterminated }"),
        "isa = PBXGroup; /* unterminated }"
    );
}
