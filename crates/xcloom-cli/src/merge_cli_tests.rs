use super::*;
use tempfile::TempDir;

fn resolve_single_conflict_block(text: &str, pick_ours: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut state = 0u8; // 0 = outside, 1 = ours, 2 = theirs
    let mut block_count = 0usize;
    for line in text.split_inclusive('\n') {
        if line.starts_with("<<<<<<<") {
            assert_eq!(state, 0, "nested conflict marker:\n{text}");
            state = 1;
            block_count += 1;
            continue;
        }
        if line.starts_with("=======") {
            assert_eq!(state, 1, "unexpected ======= marker:\n{text}");
            state = 2;
            continue;
        }
        if line.starts_with(">>>>>>>") {
            assert_eq!(state, 2, "unexpected >>>>>>> marker:\n{text}");
            state = 0;
            continue;
        }
        match state {
            0 => out.push_str(line),
            1 if pick_ours => out.push_str(line),
            2 if !pick_ours => out.push_str(line),
            _ => {}
        }
    }
    assert_eq!(state, 0, "unterminated conflict block:\n{text}");
    assert_eq!(
        block_count, 1,
        "pbxproj conflict must emit strictly 1 conflict block, got {block_count}:\n{text}"
    );
    out
}

fn assert_both_conflict_sides_valid_and_preserve_clean_edits(
    td: &TempDir,
    label: &str,
    written: &str,
    expected_both: &[&str],
    expected_ours_only: &[&str],
    expected_theirs_only: &[&str],
) -> (String, String) {
    let resolved_ours = resolve_single_conflict_block(written, true);
    let resolved_theirs = resolve_single_conflict_block(written, false);

    for (side_name, text) in [("ours", &resolved_ours), ("theirs", &resolved_theirs)] {
        let p = td.path().join(format!("{label}_{side_name}.pbxproj"));
        fs::write(&p, text).unwrap();
        let (verify_rep, is_valid) = execute_verify_pbxproj(&p).unwrap();
        assert!(
            is_valid,
            "{label} ({side_name}) MUST pass xcloom merge verify with 0 violations, got: {verify_rep}\n{text}"
        );
        for needle in expected_both {
            assert!(
                text.contains(needle),
                "{label} ({side_name}) MUST preserve non-conflicting change `{needle}`:\n{text}"
            );
        }
    }
    for needle in expected_ours_only {
        assert!(
            resolved_ours.contains(needle),
            "{label} (ours) missing `{needle}`:\n{resolved_ours}"
        );
    }
    for needle in expected_theirs_only {
        assert!(
            resolved_theirs.contains(needle),
            "{label} (theirs) missing `{needle}`:\n{resolved_theirs}"
        );
    }
    (resolved_ours, resolved_theirs)
}

#[test]
fn p1_09_item1_pbxproj_conflict_single_block_both_sides_pass_integrity() {
    let td = TempDir::new().unwrap();
    let base_p = td.path().join("base.pbxproj");
    let ours_p = td.path().join("ours.pbxproj");
    let theirs_p = td.path().join("theirs.pbxproj");

    // Case 1: DuplicateAddDivergence (Shared.swift added with fileEncoding = 4 on ours and
    // fileEncoding = 10 on theirs) PLUS clean non-conflicting Alpha.swift on ours AND clean
    // non-conflicting Beta.swift on theirs.
    let render_shared = |extra_top: &str,
                         extra_bottom: &str,
                         child_top: &str,
                         child_bottom: &str| {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tclasses = {{\n\t}};\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_top}\t\t111111111111111111111101 /* main.swift */ = {{\n\t\t\tisa = PBXFileReference;\n\t\t\tlastKnownFileType = sourcecode.swift;\n\t\t\tpath = main.swift;\n\t\t\tsourceTree = \"<group>\";\n\t\t}};\n\t\t333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n{child_top}\t\t\t\t111111111111111111111101,\n\t\t\t\t333333333333333333333301,\n{child_bottom}\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t}};\n\t\t555555555555555555555501 /* Sources */ = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};\n\t\t666666666666666666666601 /* Debug */ = {{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {{\n\t\t\t\tSWIFT_VERSION = 5.0;\n\t\t\t}};\n\t\t\tname = Debug;\n\t\t}};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 /* App */ = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 /* Project object */ = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n{extra_bottom}\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };

    let base = render_shared("", "", "", "");
    let ours = render_shared(
        "\t\t0000000000000000000000AA /* Shared.swift */ = {\n\t\t\tisa = PBXFileReference;\n\t\t\tfileEncoding = 4;\n\t\t\tlastKnownFileType = sourcecode.swift;\n\t\t\tpath = Shared.swift;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Alpha.swift; sourceTree = \"<group>\"; };\n",
        "",
        "\t\t\t\t0000000000000000000000AA,\n\t\t\t\t1111111111111111111111AA,\n",
        "",
    );
    let theirs = render_shared(
        "",
        "\t\tFFFFFFFFFFFFFFFFFFFFFFBB /* Shared.swift */ = {\n\t\t\tisa = PBXFileReference;\n\t\t\tfileEncoding = 10;\n\t\t\tlastKnownFileType = sourcecode.swift;\n\t\t\tpath = Shared.swift;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Beta.swift; sourceTree = \"<group>\"; };\n",
        "",
        "\t\t\t\tFFFFFFFFFFFFFFFFFFFFFFBB,\n\t\t\t\t2222222222222222222222BB,\n",
    );

    fs::write(&base_p, &base).unwrap();
    fs::write(&ours_p, &ours).unwrap();
    fs::write(&theirs_p, &theirs).unwrap();

    let (report, had_conflicts) = execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(had_conflicts, "expected DuplicateAddDivergence conflict");
    assert_eq!(report["conflict_markers_written"], true);

    let written = fs::read_to_string(&ours_p).unwrap();
    assert_both_conflict_sides_valid_and_preserve_clean_edits(
        &td,
        "dup_add",
        &written,
        &["Alpha.swift", "Beta.swift", "Shared.swift"],
        &["fileEncoding = 4;"],
        &["fileEncoding = 10;"],
    );

    // stderr summary MUST list conflicted object(s), their 24-hex IDs, and the real --path repo path!
    let stderr_msg =
        format_pbxproj_conflict_stderr(&report, Some(Path::new("Demo.xcodeproj/project.pbxproj")));
    assert!(
        stderr_msg.contains("Shared.swift")
            && stderr_msg.contains("0000000000000000000000AA")
            && stderr_msg.contains("FFFFFFFFFFFFFFFFFFFFFFBB")
            && stderr_msg.contains("Demo.xcodeproj/project.pbxproj")
            && stderr_msg.contains("xcloom merge verify Demo.xcodeproj/project.pbxproj")
            && !stderr_msg.contains("ours.pbxproj"),
        "stderr must list conflicted objects, 24-hex IDs, and real repo path in verify hint, got:\n{stderr_msg}"
    );

    // Case 2: Mixed DeleteVsReference + BuildSettingDivergence + clean Alpha.swift (ours) +
    // clean Beta.swift (theirs). BOTH sides MUST preserve Alpha.swift AND Beta.swift AND pass
    // xcloom merge verify with 0 dangling references!
    let del_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t111111111111111111111102 /* Legacy.swift */ = {isa = PBXFileReference; path = Legacy.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t111111111111111111111101,\n\t\t\t\t111111111111111111111102,\n\t\t\t\t333333333333333333333301,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 /* App */ = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 /* Project object */ = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let del_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t111111111111111111111101,\n\t\t\t\t1111111111111111111111AA,\n\t\t\t\t333333333333333333333301,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.9; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 /* App */ = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 /* Project object */ = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let del_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t111111111111111111111102 /* Legacy.swift */ = {isa = PBXFileReference; path = Legacy.swift; sourceTree = \"<group>\"; };\n\t\t222222222222222222222299 /* Legacy.swift in Sources */ = {isa = PBXBuildFile; fileRef = 111111111111111111111102; };\n\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t111111111111111111111101,\n\t\t\t\t111111111111111111111102,\n\t\t\t\t2222222222222222222222BB,\n\t\t\t\t333333333333333333333301,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n\t\t555555555555555555555501 /* Sources */ = {isa = PBXSourcesBuildPhase; files = (222222222222222222222299,); };\n\t\t666666666666666666666601 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 6.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 /* App */ = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 /* Project object */ = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";

    fs::write(&base_p, del_base).unwrap();
    fs::write(&ours_p, del_ours).unwrap();
    fs::write(&theirs_p, del_theirs).unwrap();
    let (del_report, del_conflict) =
        execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(del_conflict);
    assert_eq!(del_report["conflict_markers_written"], true);

    let del_written = fs::read_to_string(&ours_p).unwrap();
    let (del_res_ours, del_res_theirs) = assert_both_conflict_sides_valid_and_preserve_clean_edits(
        &td,
        "del_vs_ref",
        &del_written,
        &["Alpha.swift", "Beta.swift"],
        &["SWIFT_VERSION = 5.9;"],
        &["SWIFT_VERSION = 6.0;", "Legacy.swift"],
    );
    assert!(
        !del_res_ours.contains("Legacy.swift"),
        "ours side must keep Legacy.swift deleted cleanly without dangling PBXBuildFile"
    );
    assert!(
        del_res_theirs.contains("222222222222222222222299"),
        "theirs side must retain PBXBuildFile referencing resurrected Legacy.swift"
    );

    let del_stderr = format_pbxproj_conflict_stderr(&del_report, None);
    assert!(
        del_stderr.contains("111111111111111111111102")
            && del_stderr.contains("666666666666666666666601")
            && del_stderr.contains("xcloom merge verify "),
        "stderr must list conflicted object IDs and verify command:\n{del_stderr}"
    );

    // Case 3: OrderedListConflict (middle buildPhases insertion) + clean Alpha.swift (ours)
    // + clean Beta.swift (theirs) -> BOTH sides preserve Alpha.swift AND Beta.swift AND pass verify!
    let ord_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t555555555555555555555502 = {isa = PBXFrameworksBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501, 555555555555555555555502,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let ord_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (1111111111111111111111AA, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t555555555555555555555502 = {isa = PBXFrameworksBuildPhase; files = (); };\n\t\tAA0000000000000000000001 = {isa = PBXShellScriptBuildPhase; files = (); name = Codegen; shellPath = /bin/sh; shellScript = \"swiftgen\"; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501, AA0000000000000000000001, 555555555555555555555502,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let ord_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (2222222222222222222222BB, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t555555555555555555555502 = {isa = PBXFrameworksBuildPhase; files = (); };\n\t\tBB0000000000000000000002 = {isa = PBXShellScriptBuildPhase; files = (); name = SwiftLint; shellPath = /bin/sh; shellScript = \"swiftlint\"; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501, BB0000000000000000000002, 555555555555555555555502,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";

    fs::write(&base_p, ord_base).unwrap();
    fs::write(&ours_p, ord_ours).unwrap();
    fs::write(&theirs_p, ord_theirs).unwrap();
    let (_, ord_conflict) = execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(ord_conflict);
    let ord_written = fs::read_to_string(&ours_p).unwrap();
    assert_both_conflict_sides_valid_and_preserve_clean_edits(
        &td,
        "ordered_list",
        &ord_written,
        &["Alpha.swift", "Beta.swift", "Codegen", "SwiftLint"],
        &[],
        &[],
    );
}

#[test]
fn p1_09_item2_no_git_path_preserves_theirs_only_additions() {
    let td = TempDir::new().unwrap();

    // 1. .pbxproj conflict via direct/MCP path (zero external `git` subprocess!):
    // ours adds Alpha.swift + sets SWIFT_VERSION = 5.9,
    // theirs adds Beta.swift (ONLY in theirs!) + sets SWIFT_VERSION = 6.0.
    // BOTH resolved sides of the single conflict block MUST contain BOTH Alpha.swift (ours-only)
    // AND Beta.swift (theirs-only) and pass xcloom merge verify! (This fails against both the
    // old ours-only fallback AND raw ours-vs-theirs emission!)
    let render_pbx = |swift_version: &str, extra_obj: &str, extra_child: &str| {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_obj}\t\t333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = ({extra_child}333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n\t\t666666666666666666666601 = {{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {{\n\t\t\t\tSDKROOT = macosx;\n\t\t\t\tSWIFT_VERSION = {swift_version};\n\t\t\t}};\n\t\t\tname = Debug;\n\t\t}};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };

    let base_p = td.path().join("base.pbxproj");
    let ours_p = td.path().join("ours.pbxproj");
    let theirs_p = td.path().join("theirs.pbxproj");
    fs::write(&base_p, render_pbx("5.0", "", "")).unwrap();
    fs::write(
        &ours_p,
        render_pbx(
            "5.9",
            "\t\t1111111111111111111111AA = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n",
            "1111111111111111111111AA, ",
        ),
    )
    .unwrap();
    fs::write(
        &theirs_p,
        render_pbx(
            "6.0",
            "\t\t2222222222222222222222BB = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n",
            "2222222222222222222222BB, ",
        ),
    )
    .unwrap();

    let err = run_mcp_merge(&json!({
        "action": "pbxproj",
        "base": base_p.to_str().unwrap(),
        "ours": ours_p.to_str().unwrap(),
        "theirs": theirs_p.to_str().unwrap(),
    }))
    .expect_err("MCP merge on conflict must return Err containing structured report");
    let report: Value = serde_json::from_str(&err.to_string()).expect("valid JSON report");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "conflict");
    assert_eq!(report["in_place"], true);
    assert_eq!(report["conflict_markers_written"], true);

    let written = fs::read_to_string(&ours_p).unwrap();
    assert_both_conflict_sides_valid_and_preserve_clean_edits(
        &td,
        "nogit_mcp",
        &written,
        &[
            "Alpha.swift",
            "1111111111111111111111AA",
            "Beta.swift",
            "2222222222222222222222BB",
        ],
        &["SWIFT_VERSION = 5.9;"],
        &["SWIFT_VERSION = 6.0;"],
    );

    // 2. .xcstrings conflict with allow_git_merge_file = false (zero external `git` subprocess!)
    // MUST preserve a key added ONLY in theirs alongside the conflicted greeting key.
    let xs_base = td.path().join("base.xcstrings");
    let xs_ours = td.path().join("ours.xcstrings");
    let xs_theirs = td.path().join("theirs.xcstrings");
    fs::write(
        &xs_base,
        "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"Base\" } }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
    )
    .unwrap();
    fs::write(
        &xs_ours,
        "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"Hello Ours\" } }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
    )
    .unwrap();
    fs::write(
        &xs_theirs,
        "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"Hello Theirs\" } }\n      }\n    },\n    \"theirs_only_key\" : {\n      \"localizations\" : {\n        \"en\" : { \"stringUnit\" : { \"state\" : \"translated\", \"value\" : \"From Theirs\" } }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
    )
    .unwrap();

    let (xs_report, xs_conflicts) =
        execute_xcstrings_merge_inner(&xs_base, &xs_ours, &xs_theirs, None, false).unwrap();
    assert!(xs_conflicts);
    assert_eq!(xs_report["ok"], false);
    assert_eq!(xs_report["in_place"], true);
    assert_eq!(xs_report["conflict_markers_written"], true);
    let xs_written = fs::read_to_string(&xs_ours).unwrap();
    assert!(
        xs_written.contains("<<<<<<<")
            && xs_written.contains("=======")
            && xs_written.contains(">>>>>>>")
            && xs_written.contains("Hello Ours")
            && xs_written.contains("Hello Theirs")
            && xs_written.contains("theirs_only_key"),
        "xcstrings no-git conflict markers must preserve both sides and theirs-only additions:\n{xs_written}"
    );
    // The command reports the conflict as `merge_conflict`, not a generic runtime error.
    let xs_ours2 = td.path().join("ours2.xcstrings");
    fs::write(
        &xs_ours2,
        fs::read_to_string(&xs_base)
            .unwrap()
            .replace("\"Base\"", "\"Hello Ours\""),
    )
    .unwrap();
    let err = run_merge_sub(
        MergeSub::Xcstrings {
            base: xs_base.clone(),
            ours: xs_ours2,
            theirs: xs_theirs.clone(),
            out: Some(td.path().join("merged2.xcstrings")),
            path: None,
        },
        false,
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), MERGE_CONFLICT_CODE);

    // 3. Clean trailing buildPhases append surfaces structured `warnings` in driver report.
    let bp_base = td.path().join("bp_base.pbxproj");
    let bp_ours = td.path().join("bp_ours.pbxproj");
    let bp_theirs = td.path().join("bp_theirs.pbxproj");
    let render_bp = |extra_def: &str, phases: &str| {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n\t\t333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n{extra_def}\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = ({phases}); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };
    fs::write(&bp_base, render_bp("", "555555555555555555555501,")).unwrap();
    fs::write(
        &bp_ours,
        render_bp(
            "\t\tAA0000000000000000000001 = {isa = PBXShellScriptBuildPhase; files = (); name = SwiftLint; shellPath = /bin/sh; shellScript = \"swiftlint\"; };\n",
            "555555555555555555555501, AA0000000000000000000001,",
        ),
    )
    .unwrap();
    fs::write(
        &bp_theirs,
        render_bp(
            "\t\tBB0000000000000000000002 = {isa = PBXCopyFilesBuildPhase; dstPath = \"\"; dstSubfolderSpec = 10; files = (); name = Embed; };\n",
            "555555555555555555555501, BB0000000000000000000002,",
        ),
    )
    .unwrap();

    let (bp_report, bp_conflicts) =
        execute_pbxproj_merge(&bp_base, &bp_ours, &bp_theirs, None).unwrap();
    assert!(!bp_conflicts);
    assert_eq!(bp_report["ok"], true);
    let warnings = bp_report["warnings"]
        .as_array()
        .expect("warnings array present in clean merge report");
    assert!(
        warnings
            .iter()
            .filter_map(|w| w.as_str())
            .any(|w| w.contains("SwiftLint") && w.contains("Embed")),
        "expected warning mentioning both SwiftLint and Embed, got: {warnings:?}"
    );

    // 4. Git merge driver command quotes placeholders and passes --path "%P" so paths with
    // spaces (e.g. `Food Truck.xcodeproj/project.pbxproj`) never split across shell words.
    assert!(PBXPROJ_DRIVER_CMD.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""));
    assert!(XCSTRINGS_DRIVER_CMD.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""));
}

#[test]
fn p0_13_merge_driver_quotes_placeholders_resolves_canonical_exe_and_handles_spaces() {
    let td = TempDir::new().unwrap();

    // 1. Non-GUI Homebrew path resolves to canonical executable path.
    let brew_bin = td.path().join("opt/homebrew/bin");
    fs::create_dir_all(&brew_bin).unwrap();
    let brew_exe = brew_bin.join("xcloom");
    fs::write(&brew_exe, "#!/bin/sh\n").unwrap();
    let resolved_brew = resolve_merge_driver_binary_with(
        Some(&brew_exe),
        Some(brew_bin.as_os_str()),
        GUI_SAFE_SYSTEM_PATH_DIRS,
    );
    let canon_brew = fs::canonicalize(&brew_exe).unwrap();
    assert_eq!(resolved_brew, canon_brew.to_string_lossy());

    // 2. Binary path containing spaces is POSIX single-quoted so `sh -c` keeps it intact.
    let spaced_bin = td.path().join("My Tools/App's Bin");
    fs::create_dir_all(&spaced_bin).unwrap();
    let spaced_exe = spaced_bin.join("xcloom");
    fs::write(&spaced_exe, "#!/bin/sh\n").unwrap();
    let resolved_spaced = resolve_merge_driver_binary_with(
        Some(&spaced_exe),
        Some(spaced_bin.as_os_str()),
        GUI_SAFE_SYSTEM_PATH_DIRS,
    );
    assert!(
        resolved_spaced.starts_with('\'') && resolved_spaced.ends_with('\''),
        "expected shell-quoted executable path, got: {resolved_spaced}"
    );
    let (pbx_cmd, xcs_cmd) = format_git_merge_driver_commands_for_bin(&resolved_spaced);
    assert!(pbx_cmd.ends_with(" merge pbxproj \"%O\" \"%A\" \"%B\" --path \"%P\""));
    assert!(xcs_cmd.ends_with(" merge xcstrings \"%O\" \"%A\" \"%B\" --path \"%P\""));

    // 3. GUI-safe system directory falls back to bare `xcloom`.
    let safe_dir = td.path().join("usr_bin");
    fs::create_dir_all(&safe_dir).unwrap();
    let safe_exe = safe_dir.join("xcloom");
    fs::write(&safe_exe, "#!/bin/sh\n").unwrap();
    let safe_str = safe_dir.to_string_lossy().into_owned();
    let resolved_safe = resolve_merge_driver_binary_with(
        Some(&safe_exe),
        Some(safe_dir.as_os_str()),
        &[safe_str.as_str()],
    );
    assert_eq!(resolved_safe, "xcloom");

    // 4. `install_git_merge_drivers` writes quoted placeholders inside a repo path with spaces.
    let repo = td.path().join("Food Truck Repo");
    fs::create_dir_all(repo.join("Food Truck.xcodeproj")).unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q"])
        .status()
        .unwrap()
        .success());
    let rep = install_git_merge_drivers(&repo).unwrap();
    let pbx_drv = rep["drivers"]["xcloom-pbxproj"].as_str().unwrap();
    let xcs_drv = rep["drivers"]["xcloom-xcstrings"].as_str().unwrap();
    assert!(
        pbx_drv.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""),
        "{pbx_drv}"
    );
    assert!(
        xcs_drv.contains("\"%O\" \"%A\" \"%B\" --path \"%P\""),
        "{xcs_drv}"
    );
    let cfg_out = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["config", "--local", "--get", "merge.xcloom-pbxproj.driver"])
        .output()
        .unwrap();
    assert!(cfg_out.status.success());
    assert_eq!(String::from_utf8_lossy(&cfg_out.stdout).trim(), pbx_drv);
}

#[test]
fn p1_09_merge_verify_valid_dangling_and_conflict_markers() {
    let td = TempDir::new().unwrap();
    let proj_dir = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    let valid_p = proj_dir.join("project.pbxproj");

    let valid_pbx = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    fs::write(&valid_p, valid_pbx).unwrap();

    // 1. Valid file passes (directly and via .xcodeproj bundle path + MCP verify).
    let (ok_rep, ok_valid) = execute_verify_pbxproj(&valid_p).unwrap();
    assert!(ok_valid);
    assert_eq!(ok_rep["ok"], true);
    assert_eq!(ok_rep["valid"], true);
    assert_eq!(ok_rep["violation_count"], 0);
    assert_eq!(ok_rep["objects_total"], 7);

    let (dir_rep, dir_valid) = execute_verify_pbxproj(&proj_dir).unwrap();
    assert!(dir_valid);
    assert_eq!(dir_rep["ok"], true);

    let mcp_ok = run_mcp_merge(&json!({
        "action": "verify",
        "pbxproj": valid_p.to_str().unwrap(),
    }))
    .expect("MCP verify on valid pbxproj must succeed");
    let mcp_ok_val: Value = serde_json::from_str(&mcp_ok).unwrap();
    assert_eq!(mcp_ok_val["ok"], true);

    // 2. Dangling 24-hex references in PBXGroup.children AND fileSystemSynchronizedGroups MUST fail
    // and report every dangling target ID.
    let dangling_p = td.path().join("dangling.pbxproj");
    let dangling_pbx = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 77;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301, FFFFFFFFFFFFFFFFFFFFFFBB,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); fileSystemSynchronizedGroups = (DEAD00000000000000000099,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    fs::write(&dangling_p, dangling_pbx).unwrap();

    let (bad_rep, bad_valid) = execute_verify_pbxproj(&dangling_p).unwrap();
    assert!(!bad_valid);
    assert_eq!(bad_rep["ok"], false);
    assert_eq!(bad_rep["valid"], false);
    assert_eq!(bad_rep["violation_count"], 2);
    let msgs: Vec<&str> = bad_rep["violation_messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        msgs.iter().any(|m| m.contains("FFFFFFFFFFFFFFFFFFFFFFBB"))
            && msgs.iter().any(|m| m.contains("DEAD00000000000000000099")),
        "expected both dangling 24-hex IDs reported, got: {msgs:?}"
    );

    let mcp_err = run_mcp_merge(&json!({
        "action": "verify",
        "pbxproj": dangling_p.to_str().unwrap(),
    }))
    .expect_err("MCP verify on dangling pbxproj must fail");
    assert!(mcp_err.to_string().contains("FFFFFFFFFFFFFFFFFFFFFFBB"));

    // 3. Complete OR partial/stray conflict markers MUST explicitly report residual conflict markers!
    for (name, sample) in [
        ("full", "<<<<<<< ours\nfoo\n=======\nbar\n>>>>>>> theirs\n"),
        (
            "stray_end",
            "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n>>>>>>> theirs\n}\n",
        ),
        (
            "stray_mid",
            "// !$*UTF8*$!\n{\n=======\n\tarchiveVersion = 1;\n}\n",
        ),
        (
            "stray_start",
            "// !$*UTF8*$!\n{\n<<<<<<< ours\n\tarchiveVersion = 1;\n}\n",
        ),
    ] {
        let conflict_p = td.path().join(format!("conflicted_{name}.pbxproj"));
        fs::write(&conflict_p, sample).unwrap();
        let (cm_rep, cm_valid) = execute_verify_pbxproj(&conflict_p).unwrap();
        assert!(!cm_valid, "{name} conflict markers must fail verify");
        assert_eq!(cm_rep["ok"], false);
        assert_eq!(cm_rep["has_conflict_markers"], true);
        let cm_msg = cm_rep["violation_messages"][0].as_str().unwrap_or("");
        assert!(
            cm_msg.contains("residual conflict markers"),
            "{name} must explicitly report residual conflict markers, got: {cm_msg}"
        );
    }
}

#[test]
fn p1_09_rule2_explicit_per_side_fallback_and_stderr_dropped_list() {
    let td = TempDir::new().unwrap();
    let base_p = td.path().join("base.pbxproj");
    let ours_p = td.path().join("ours.pbxproj");
    let theirs_p = td.path().join("theirs.pbxproj");

    // Trigger a genuine per-side strengthened-verify failure on `theirs` ONLY:
    // - base has XCConfigurationList (7777...01) with TWO build configurations: Debug (6666...01)
    //   and Release (6666...02).
    // - ours cleanly deletes Debug (theirs does not touch Debug), modifies Release
    //   (SWIFT_VERSION = 5.9), and cleanly adds Alpha.swift (1111...AA).
    // - theirs deletes Release (DeleteVsModify conflict with ours!), leaves Debug untouched,
    //   and cleanly adds Beta.swift (2222...BB).
    // Now:
    // - On `ours` side: Debug is deleted cleanly and Release survives -> XCConfigurationList
    //   keeps `(Release,)` and BOTH Alpha.swift and Beta.swift are merged cleanly -> PASSES verify!
    // - On `theirs` side: merging ours's clean deletion of Debug together with theirs's deletion
    //   of Release leaves XCConfigurationList.buildConfigurations EMPTY -> cascades to rootObject
    //   -> FAILS strengthened verify!
    // Rule 2 requires: ONLY `theirs` falls back to verbatim `theirs` with an explicit
    // `side_fallbacks` entry and stderr warning listing `Alpha.swift` item-by-item, while `ours`
    // STILL merges BOTH `Alpha.swift` and `Beta.swift` and passes strengthened `verify`!
    let base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t1111111111111111111111AA /* Alpha.swift */ = {isa = PBXFileReference; path = Alpha.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 1111111111111111111111AA, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.9; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t2222222222222222222222BB /* Beta.swift */ = {isa = PBXFileReference; path = Beta.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 /* App */ = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 2222222222222222222222BB, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";

    fs::write(&base_p, base).unwrap();
    fs::write(&ours_p, ours).unwrap();
    fs::write(&theirs_p, theirs).unwrap();

    let (report, had_conflicts) = execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(had_conflicts);
    let fallbacks = report["side_fallbacks"]
        .as_array()
        .expect("side_fallbacks must be present");
    assert_eq!(
        fallbacks.len(),
        1,
        "ONLY the failing theirs side must fall back (ours must stay merged), got: {fallbacks:?}"
    );
    assert_eq!(fallbacks[0]["side"], "theirs");
    let dropped: Vec<&str> = fallbacks[0]["dropped_other_side_changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        dropped.iter().any(|d| d.contains("Alpha.swift")),
        "fallback must enumerate clean ours additions item-by-item, got: {dropped:?}"
    );

    let stderr_msg =
        format_pbxproj_conflict_stderr(&report, Some(Path::new("Demo.xcodeproj/project.pbxproj")));
    assert!(
        stderr_msg
            .contains("WARNING: `theirs` side could not auto-merge clean changes from `ours`")
            && stderr_msg.contains("Choosing `theirs` will drop these clean `ours` change(s):")
            && stderr_msg.contains("Alpha.swift"),
        "stderr must explicitly warn and list dropped ours changes, got:\n{stderr_msg}"
    );

    let written = fs::read_to_string(&ours_p).unwrap();
    let resolved_ours = resolve_single_conflict_block(&written, true);
    let resolved_theirs = resolve_single_conflict_block(&written, false);
    // Merged ours side passes verify AND preserves BOTH Alpha.swift (ours) and Beta.swift (theirs)
    let r_ours_p = td.path().join("r_ours.pbxproj");
    fs::write(&r_ours_p, &resolved_ours).unwrap();
    let (v_o, ok_o) = execute_verify_pbxproj(&r_ours_p).unwrap();
    assert!(ok_o, "merged ours side must pass verify: {v_o}");
    assert!(
        resolved_ours.contains("Alpha.swift") && resolved_ours.contains("Beta.swift"),
        "merged ours side must keep BOTH Alpha.swift and Beta.swift:\n{resolved_ours}"
    );

    // Verbatim theirs fallback passes verify and keeps Debug + Beta.swift (without Alpha.swift)
    let r_theirs_p = td.path().join("r_theirs.pbxproj");
    fs::write(&r_theirs_p, &resolved_theirs).unwrap();
    let (v_t, ok_t) = execute_verify_pbxproj(&r_theirs_p).unwrap();
    assert!(ok_t, "verbatim theirs fallback must pass verify: {v_t}");
    assert!(
        resolved_theirs.contains("Beta.swift")
            && resolved_theirs.contains("Debug")
            && !resolved_theirs.contains("Alpha.swift")
    );

    // Also test the mirrored `ours`-side fallback (swapping ours/theirs so ONLY `ours` fails
    // strengthened verify and falls back to verbatim `ours` while `theirs` stays merged!).
    fs::write(&ours_p, theirs).unwrap();
    fs::write(&theirs_p, ours).unwrap();
    let (ours_fb_rep, ours_fb_conflict) =
        execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(ours_fb_conflict);
    let ours_fbs = ours_fb_rep["side_fallbacks"].as_array().unwrap();
    assert_eq!(ours_fbs.len(), 1);
    assert_eq!(ours_fbs[0]["side"], "ours");
    let ours_fb_stderr = format_pbxproj_conflict_stderr(
        &ours_fb_rep,
        Some(Path::new("Demo.xcodeproj/project.pbxproj")),
    );
    assert!(
        ours_fb_stderr
            .contains("WARNING: `ours` side could not auto-merge clean changes from `theirs`")
            && ours_fb_stderr.contains("Choosing `ours` will drop these clean `theirs` change(s):")
            && ours_fb_stderr.contains("Alpha.swift"),
        "ours-side fallback stderr must warn and list dropped theirs changes:\n{ours_fb_stderr}"
    );

    // Also confirm `errpath` (ours deletes Release, theirs deletes Debug, both add clean
    // settings): NEITHER side prunes PBXNativeTarget `App`; BOTH sides fall back to valid
    // verbatim branch files with `side_fallbacks` enumerating the dropped clean changes!
    let err_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = macosx; }; name = Debug; };\n\t\t777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601, 666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let err_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { OURS_SETTING = YES; SDKROOT = macosx; }; name = Debug; };\n\t\t777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let err_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t111111111111111111111101 = {isa = PBXFileReference; path = main.swift; sourceTree = \"<group>\"; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (111111111111111111111101, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666600 = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = macosx; THEIRS_SETTING = YES; }; name = Debug; };\n\t\t777777777777777777777700 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666600,); defaultConfigurationName = Debug; };\n\t\t666666666666666666666602 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Release; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666602,); defaultConfigurationName = Release; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777700; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    fs::write(&base_p, err_base).unwrap();
    fs::write(&ours_p, err_ours).unwrap();
    fs::write(&theirs_p, err_theirs).unwrap();
    let (ep_rep, ep_conflict) = execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(ep_conflict);
    assert_eq!(ep_rep["side_fallbacks"].as_array().unwrap().len(), 2);
    let ep_written = fs::read_to_string(&ours_p).unwrap();
    let ep_ours = resolve_single_conflict_block(&ep_written, true);
    let ep_theirs = resolve_single_conflict_block(&ep_written, false);
    assert!(
        ep_ours.contains("PBXNativeTarget") && ep_ours.contains("888888888888888888888801"),
        "errpath ours side MUST NEVER delete target App:\n{ep_ours}"
    );
    assert!(
        ep_theirs.contains("PBXNativeTarget") && ep_theirs.contains("888888888888888888888801"),
        "errpath theirs side MUST NEVER delete target App:\n{ep_theirs}"
    );
    let ep_stderr =
        format_pbxproj_conflict_stderr(&ep_rep, Some(Path::new("Demo.xcodeproj/project.pbxproj")));
    assert!(
        ep_stderr.contains("WARNING: `ours` side") && ep_stderr.contains("WARNING: `theirs` side"),
        "errpath stderr must warn for both fallback sides:\n{ep_stderr}"
    );

    // Also confirm Err path (unparseable base) returns structured JSON with `side_fallbacks`
    // AND `format_pbxproj_conflict_stderr` prints non-empty warnings (never silent!).
    let broken_base = td.path().join("broken_base.pbxproj");
    let broken_out = td.path().join("broken_out.pbxproj");
    fs::write(&broken_base, "{ broken").unwrap();
    let (err_rep, err_had_conflict) =
        execute_pbxproj_merge(&broken_base, &ours_p, &theirs_p, Some(&broken_out)).unwrap();
    assert!(err_had_conflict);
    assert_eq!(err_rep["status"], "error");
    assert_eq!(err_rep["conflict_markers_written"], true);
    assert_eq!(err_rep["side_fallbacks"].as_array().unwrap().len(), 2);
    let err_stderr =
        format_pbxproj_conflict_stderr(&err_rep, Some(Path::new("Demo.xcodeproj/project.pbxproj")));
    assert!(
        err_stderr.contains("semantic merge error")
            && err_stderr.contains("WARNING: `ours` side")
            && err_stderr.contains("WARNING: `theirs` side"),
        "Err fallback path must emit explicit warnings to stderr and JSON (never silent):\n{err_stderr}"
    );
}

#[test]
fn p1_09_rule3_stderr_conflict_ids_and_gdel_pruned_items() {
    let td = TempDir::new().unwrap();
    let base_p = td.path().join("base.pbxproj");
    let ours_p = td.path().join("ours.pbxproj");
    let theirs_p = td.path().join("theirs.pbxproj");

    // 1. N7: DuplicateAddDivergence keeps original branch IDs on BOTH sides, matching stderr verbatim!
    let render_n7 = |extra_obj: &str, extra_child: &str| {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{extra_obj}\t\t333333333333333333333301 = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = ({extra_child}333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };
    fs::write(&base_p, render_n7("", "")).unwrap();
    fs::write(
        &ours_p,
        render_n7(
            "\t\t0000000000000000000000AA = {isa = PBXFileReference; fileEncoding = 4; path = Shared.swift; sourceTree = \"<group>\"; };\n",
            "0000000000000000000000AA, ",
        ),
    )
    .unwrap();
    fs::write(
        &theirs_p,
        render_n7(
            "\t\tFFFFFFFFFFFFFFFFFFFFFFBB = {isa = PBXFileReference; fileEncoding = 10; path = Shared.swift; sourceTree = \"<group>\"; };\n",
            "FFFFFFFFFFFFFFFFFFFFFFBB, ",
        ),
    )
    .unwrap();

    let (rep, had_conflicts) = execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(had_conflicts);
    let written = fs::read_to_string(&ours_p).unwrap();
    let (res_ours, res_theirs) = assert_both_conflict_sides_valid_and_preserve_clean_edits(
        &td,
        "rule3_n7",
        &written,
        &["Shared.swift"],
        &["0000000000000000000000AA", "fileEncoding = 4;"],
        &["FFFFFFFFFFFFFFFFFFFFFFBB", "fileEncoding = 10;"],
    );
    assert!(!res_ours.contains("FFFFFFFFFFFFFFFFFFFFFFBB"));
    assert!(!res_theirs.contains("0000000000000000000000AA"));

    let stderr_n7 = format_pbxproj_conflict_stderr(&rep, None);
    for c in rep["conflicts"].as_array().unwrap() {
        if let Some(oid) = c["ours_object_id"].as_str() {
            assert!(stderr_n7.contains(oid));
            assert!(
                res_ours.contains(oid),
                "stderr ours_id {oid} must exist verbatim in ours side"
            );
        }
        if let Some(tid) = c["theirs_object_id"].as_str() {
            assert!(stderr_n7.contains(tid));
            assert!(
                res_theirs.contains(tid),
                "stderr theirs_id {tid} must exist verbatim in theirs side"
            );
        }
    }

    // 2. GDEL: ours deletes Feature group, theirs adds NewFile.swift inside Feature + Sources ->
    // ours side prunes NewFile.swift + its PBXBuildFile and lists BOTH in stderr!
    let gdel_base = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t444444444444444444444402 = {isa = PBXGroup; children = (); path = Feature; sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let gdel_ours = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    let gdel_theirs = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {\n\t\tAB0000000000000000000F01 = {isa = PBXFileReference; path = NewFile.swift; sourceTree = \"<group>\"; };\n\t\tAB0000000000000000000B01 = {isa = PBXBuildFile; fileRef = AB0000000000000000000F01; };\n\t\t333333333333333333333301 = {isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; };\n\t\t444444444444444444444401 = {isa = PBXGroup; children = (444444444444444444444402, 333333333333333333333301,); sourceTree = \"<group>\"; };\n\t\t444444444444444444444402 = {isa = PBXGroup; children = (AB0000000000000000000F01,); path = Feature; sourceTree = \"<group>\"; };\n\t\t555555555555555555555501 = {isa = PBXSourcesBuildPhase; files = (AB0000000000000000000B01,); };\n\t\t666666666666666666666601 = {isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };\n\t\t777777777777777777777701 = {isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; };\n\t\t888888888888888888888801 = {isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; };\n\t\t999999999999999999999901 = {isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); };\n\t};\n\trootObject = 999999999999999999999901;\n}\n";
    fs::write(&base_p, gdel_base).unwrap();
    fs::write(&ours_p, gdel_ours).unwrap();
    fs::write(&theirs_p, gdel_theirs).unwrap();

    let (gdel_rep, gdel_conflict) =
        execute_pbxproj_merge(&base_p, &ours_p, &theirs_p, None).unwrap();
    assert!(gdel_conflict);
    let gdel_written = fs::read_to_string(&ours_p).unwrap();
    let (gdel_o, _) = assert_both_conflict_sides_valid_and_preserve_clean_edits(
        &td,
        "rule4_gdel_cli",
        &gdel_written,
        &[],
        &[],
        &["NewFile.swift"],
    );
    assert!(!gdel_o.contains("NewFile.swift"));
    let gdel_stderr = format_pbxproj_conflict_stderr(&gdel_rep, None);
    assert!(
        gdel_stderr.contains("Pruned dependent object(s) on `ours` side:")
            && gdel_stderr.contains("NewFile.swift"),
        "GDEL stderr must name pruned NewFile.swift on ours side, got:\n{gdel_stderr}"
    );
}
