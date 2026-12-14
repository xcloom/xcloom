use super::*;

#[test]
fn openstep_decodes_all_standard_c_escapes_and_utf8_backslash() {
    let src =
        "{ esc = \"\\\"\\'\\\\\\a\\b\\f\\n\\r\\t\\v\"; uni = \"\\é\\中\"; unk = \"\\x\\u0041\"; }";
    let root = parse_openstep_pbxproj(src).unwrap();
    assert_eq!(root.get_str("esc"), Some("\"'\\\x07\x08\x0C\n\r\t\x0B"));
    assert_eq!(root.get_str("uni"), Some("é中"));
    assert_eq!(root.get_str("unk"), Some("xu0041"));
}

#[test]
fn openstep_decodes_octal_nextstep_table_and_wraparound() {
    let src = r#"{ a = "\0\7\77\101\12\18\200\240\303\251\377\400\501"; }"#;
    let root = parse_openstep_pbxproj(src).unwrap();
    assert_eq!(
        root.get_str("a"),
        Some("\0\x07?A\n\x018\u{00A0}\u{00A9}\u{02C6}\u{2019}\0\0A")
    );
}

#[test]
fn openstep_decodes_unicode_escapes_short_long_and_surrogates() {
    let src = r#"{
        empty = "\U";
        one = "\U4";
        two = "\U41";
        four = "\U00E9";
        five = "\U00414";
        emoji = "\UD83D\UDE00";
    }"#;
    let root = parse_openstep_pbxproj(src).unwrap();
    assert_eq!(root.get_str("empty"), Some("\0"));
    assert_eq!(root.get_str("one"), Some("\x04"));
    assert_eq!(root.get_str("two"), Some("A"));
    assert_eq!(root.get_str("four"), Some("é"));
    assert_eq!(root.get_str("five"), Some("A4"));
    assert_eq!(root.get_str("emoji"), Some("😀"));

    assert!(parse_openstep_pbxproj(r#"{ bad = "\UD83D"; }"#).is_err());
    assert!(parse_openstep_pbxproj(r#"{ bad = "\UDE00"; }"#).is_err());
    assert!(parse_openstep_pbxproj(r#"{ bad = "\UD83D\U0041"; }"#).is_err());
}

#[test]
fn openstep_data_literals_handle_whitespace_empty_and_reject_malformed() {
    let ok = parse_openstep_pbxproj("{ empty = <>; ws = <  \n\t >; hex = <  de ad\n\tBE EF >; }")
        .unwrap();
    assert_eq!(
        ok.as_dict().unwrap().get("empty"),
        Some(&PbxValue::Data(vec![]))
    );
    assert_eq!(
        ok.as_dict().unwrap().get("ws"),
        Some(&PbxValue::Data(vec![]))
    );
    assert_eq!(
        ok.as_dict().unwrap().get("hex"),
        Some(&PbxValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]))
    );

    assert!(parse_openstep_pbxproj("{ bad = <a>; }").is_err());
    assert!(parse_openstep_pbxproj("{ bad = <abc>; }").is_err());
    assert!(parse_openstep_pbxproj("{ bad = <d e>; }").is_err());
    assert!(parse_openstep_pbxproj("{ bad = <zz>; }").is_err());
    assert!(parse_openstep_pbxproj("{ bad = <de /* c */ ad>; }").is_err());
    assert!(parse_openstep_pbxproj("{ bad = <dead; }").is_err());
}

#[test]
fn openstep_comments_quotes_unquoted_tokens_bom_crlf_and_duplicates() {
    let src = "\u{FEFF}// !$*UTF8*$!\r\n{\r\n\t/* before key */ _a$b.c/d:e-f /* after key */ = // line comment\r\n\t\"http://example.com /* not a comment */\";\r\n\t\"\" = 'single // not /* comment */';\r\n\tarr = (1, 2,);\r\n\t// cr-only comment\r\tnext = ok;\r\n}\r\n";
    let root = parse_openstep_pbxproj(src).unwrap();
    assert_eq!(
        root.get_str("_a$b.c/d:e-f"),
        Some("http://example.com /* not a comment */")
    );
    assert_eq!(root.get_str(""), Some("single // not /* comment */"));
    assert_eq!(root.get_str("next"), Some("ok"));
    assert_eq!(root.get_array("arr").unwrap().len(), 2);

    // Unquoted `+` is rejected (matching Apple plutil / SWBUtil).
    assert!(parse_openstep_pbxproj("{ a = foo+bar; }").is_err());
    assert!(OpenStepParser::new("{ a = foo+bar; }")
        .parse_root()
        .is_err());

    // Duplicate keys: strict mode rejects (anti-smuggling), lenient mode is last-write-wins (matching plutil).
    assert!(parse_openstep_pbxproj("{ a = 1; a = 2; }").is_err());
    let dup = OpenStepParser::new("{ a = 1; a = 2; }")
        .parse_root()
        .unwrap();
    assert_eq!(dup.get_str("a"), Some("2"));

    // Missing semicolon, double comma, trailing garbage, nesting depth > 64 all fail closed.
    assert!(parse_openstep_pbxproj("{ a = 1 }").is_err());
    assert!(OpenStepParser::new("{ a = 1 }").parse_root().is_err());
    assert!(parse_openstep_pbxproj("{ a = (1,,2); }").is_err());
    assert!(OpenStepParser::new("{ a = 1; } trailing")
        .parse_root()
        .is_err());
    assert!(parse_openstep_pbxproj("/* unterminated").is_err());

    let deep = format!("{}a{}", "{ k = ".repeat(66), "; }".repeat(66));
    assert!(parse_openstep_pbxproj(&deep).is_err());
}

#[test]
fn openstep_ref_borrows_unescaped_tokens_and_handles_large_dict_promotion() {
    let mut entries = String::from("{\n");
    entries.push_str("\tunquoted = Hello_World-1.2/3:4;\n");
    entries.push_str("\t\"quoted_plain\" = \"No escapes here $(SRCROOT)\";\n");
    entries.push_str("\t\"quoted_esc\" = \"line1\\nline2\\U00E9\";\n");
    for i in 0..32usize {
        entries.push_str(&format!("\tk{i:02} = \"val_{i:02}\";\n"));
    }
    entries.push_str("}\n");

    let root_ref = parse_openstep_pbxproj_ref(&entries).unwrap();
    let dict = root_ref.as_dict().unwrap();
    assert_eq!(dict.len(), 35);
    assert!(
        matches!(
            dict.get("unquoted").and_then(PbxValueRef::as_cow),
            Some(Cow::Borrowed("Hello_World-1.2/3:4"))
        ),
        "unquoted identifier must borrow directly from source buffer"
    );
    assert!(
        matches!(
            dict.get("quoted_plain").and_then(PbxValueRef::as_cow),
            Some(Cow::Borrowed("No escapes here $(SRCROOT)"))
        ),
        "escape-free quoted string must borrow directly from source buffer"
    );
    assert!(
        matches!(
            dict.get("quoted_esc").and_then(PbxValueRef::as_cow),
            Some(Cow::Owned(s)) if s == "line1\nline2é"
        ),
        "escaped quoted string must decode into owned String"
    );
    for i in 0..32usize {
        let k = format!("k{i:02}");
        let expected = format!("val_{i:02}");
        assert!(matches!(
            dict.get(&k).and_then(PbxValueRef::as_cow),
            Some(Cow::Borrowed(s)) if *s == expected
        ));
    }

    // Exact bit-for-bit parity with legacy owned PbxValue API and sorted iteration.
    let owned_from_ref = root_ref.clone().into_owned();
    let owned_direct = parse_openstep_pbxproj(&entries).unwrap();
    assert_eq!(owned_from_ref, owned_direct);
    let sorted_keys: Vec<&str> = dict.iter_sorted().into_iter().map(|(k, _)| k).collect();
    let mut expected_keys = sorted_keys.clone();
    expected_keys.sort();
    assert_eq!(sorted_keys, expected_keys);

    // Duplicate keys after HashMap index promotion (> 16 entries): strict fails, lenient overwrites.
    let mut dup_large = String::from("{ ");
    for i in 0..20usize {
        dup_large.push_str(&format!("k{i:02} = v{i:02}; "));
    }
    dup_large.push_str("k05 = updated; }");
    assert!(parse_openstep_pbxproj_ref(&dup_large).is_err());
    let lenient = OpenStepParser::new(&dup_large).parse_root_ref().unwrap();
    assert_eq!(lenient.get_str("k05"), Some("updated"));
    assert_eq!(lenient.as_dict().unwrap().len(), 20);
}

#[test]
fn openstep_ref_large_pbxproj_roundtrip_and_pbx_project_resolution() {
    let mut doc = String::with_capacity(256 * 1024);
    doc.push_str("// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {};\n\tobjectVersion = 56;\n\tobjects = {\n");
    let mut bf_ids = Vec::with_capacity(400);
    let mut fref_ids = Vec::with_capacity(400);
    for i in 0..400usize {
        let bfid = format!("BF{i:022X}");
        let frid = format!("FR{i:022X}");
        doc.push_str(&format!(
            "\t\t{bfid} = {{isa = PBXBuildFile; fileRef = {frid}; }};\n"
        ));
        doc.push_str(&format!(
            "\t\t{frid} = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"File{i:04}.swift\"; sourceTree = \"<group>\"; }};\n"
        ));
        bf_ids.push(bfid);
        fref_ids.push(frid);
    }
    doc.push_str("\t\tSRC000000000000000000001 = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (\n");
    for bfid in &bf_ids {
        doc.push_str(&format!("\t\t\t{bfid},\n"));
    }
    doc.push_str("\t\t); runOnlyForDeploymentPostprocessing = 0; };\n");
    doc.push_str("\t\tGRP000000000000000000001 = {isa = PBXGroup; children = (\n");
    for frid in &fref_ids {
        doc.push_str(&format!("\t\t\t{frid},\n"));
    }
    doc.push_str("\t\t); path = Sources; sourceTree = \"<group>\"; };\n");
    doc.push_str("\t\tMAIN00000000000000000001 = {isa = PBXGroup; children = (GRP000000000000000000001,); sourceTree = \"<group>\"; };\n");
    doc.push_str("\t\tCFG000000000000000000001 = {isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.big; PRODUCT_NAME = BigApp; SWIFT_VERSION = 6.0; }; name = Debug; };\n");
    doc.push_str("\t\tCL0000000000000000000001 = {isa = XCConfigurationList; buildConfigurations = (CFG000000000000000000001,); defaultConfigurationName = Debug; };\n");
    doc.push_str("\t\tTGT000000000000000000001 = {isa = PBXNativeTarget; buildConfigurationList = CL0000000000000000000001; buildPhases = (SRC000000000000000000001,); buildRules = (); dependencies = (); name = BigApp; productName = BigApp; productType = \"com.apple.product-type.application\"; };\n");
    doc.push_str("\t\tROOT00000000000000000001 = {isa = PBXProject; buildConfigurationList = CL0000000000000000000001; mainGroup = MAIN00000000000000000001; targets = (TGT000000000000000000001,); };\n");
    doc.push_str("\t};\n\trootObject = ROOT00000000000000000001;\n}\n");

    let root_ref = parse_openstep_pbxproj_ref(&doc).unwrap();
    let root_owned = parse_openstep_pbxproj(&doc).unwrap();
    assert_eq!(root_ref.into_owned(), root_owned);

    let td = tempfile::tempdir().unwrap();
    let pbx_path = td.path().join("BigApp.xcodeproj/project.pbxproj");
    let proj =
        crate::pbxproj_build::PbxProject::parse_str(&doc, td.path(), &pbx_path, "Debug").unwrap();
    assert_eq!(proj.targets.len(), 1);
    assert_eq!(proj.targets[0].sources.len(), 400);
    assert_eq!(proj.targets[0].bundle_id, "com.example.big");
}
