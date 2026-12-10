use super::*;
use std::fs;

#[test]
fn parses_nested_groups_and_preserves_declaration_order_for_xcodeproj_and_spm() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("Repo");
    let ws = root.join("MultiProj.xcworkspace");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(root.join("Modules/CoreFeature/CoreFeature.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("Modules/Networking/Networking.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("App/WorkspaceHostApp.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("Packages/DesignTokens")).unwrap();
    fs::write(
        root.join("Packages/DesignTokens/Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("Packages/AnalyticsPkg")).unwrap();
    fs::write(
        root.join("Packages/AnalyticsPkg/Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace
   version = "1.0">
   <!-- <FileRef location = "container:../CommentedEscape.xcodeproj"></FileRef> -->
   <Group
      location = "group:Modules"
      name = "Modules">
      <Group
         location = "group:CoreFeature"
         name = "CoreFeature">
         <FileRef
            location = "group:CoreFeature.xcodeproj">
         </FileRef>
      </Group>
      <FileRef
         location = "group:Networking/Networking.xcodeproj"/>
   </Group>
   <Group
      name = "VirtualFolderWithoutLocation">
      <FileRef
         location = "container:Packages/DesignTokens">
      </FileRef>
      <FileRef
         location = "self:Packages/AnalyticsPkg/Package.swift">
      </FileRef>
   </Group>
   <FileRef
      location = "container:App/WorkspaceHostApp.xcodeproj">
   </FileRef>
   <FileRef
      location = "container:Modules/CoreFeature/CoreFeature.xcodeproj">
   </FileRef>
</Workspace>
"#;
    fs::write(ws.join("contents.xcworkspacedata"), xml).unwrap();

    let parsed = parse_xcworkspace(&ws).unwrap();
    assert_eq!(parsed.workspace_dir, ws);
    assert_eq!(parsed.workspace_root, root);
    assert_eq!(
        parsed.projects,
        vec![
            root.join("Modules/CoreFeature/CoreFeature.xcodeproj"),
            root.join("Modules/Networking/Networking.xcodeproj"),
            root.join("App/WorkspaceHostApp.xcodeproj"),
        ]
    );
    assert_eq!(
        parsed.spm_packages,
        vec![
            root.join("Packages/DesignTokens"),
            root.join("Packages/AnalyticsPkg"),
        ]
    );
}

#[test]
fn parses_embedded_project_xcworkspace_self_reference() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("SingleRepo");
    let xp = root.join("Solo.xcodeproj");
    let ws = xp.join("project.xcworkspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "self:Solo.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();

    let parsed = parse_xcworkspace(&ws).unwrap();
    assert_eq!(parsed.workspace_root, root);
    assert_eq!(parsed.projects, vec![xp]);
}

#[test]
fn rejects_dotdot_traversal_absolute_schemes_and_escaping_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("OutsideSecret");
    fs::create_dir_all(outside.join("Evil.xcodeproj")).unwrap();

    let root = td.path().join("WorkspaceRoot");
    let ws = root.join("App.xcworkspace");
    fs::create_dir_all(&ws).unwrap();

    let malicious_cases = [
        r#"<Workspace version="1.0"><FileRef location="container:../OutsideSecret/Evil.xcodeproj"/></Workspace>"#,
        r#"<Workspace version="1.0"><Group location="group:Sub"><FileRef location="group:../../OutsideSecret/Evil.xcodeproj"/></Group></Workspace>"#,
        r#"<Workspace version="1.0"><Group location="container:../OutsideSecret"><FileRef location="group:Evil.xcodeproj"/></Group></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:/etc/Evil.xcodeproj"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="absolute:/tmp/Evil.xcodeproj"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="developer:Platforms/Evil.xcodeproj"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="self:../OutsideSecret/Evil.xcodeproj"/></Workspace>"#,
    ];

    for bad_xml in malicious_cases {
        let err = parse_xcworkspacedata_xml(bad_xml, &ws, &root).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("workspace root")
                || msg.contains("absolute path")
                || msg.contains("location scheme")
                || msg.contains("escapes"),
            "unexpected traversal error for '{bad_xml}': {msg}"
        );
    }

    #[cfg(unix)]
    {
        // Direct `.xcodeproj` symlink escaping workspace root
        std::os::unix::fs::symlink(
            outside.join("Evil.xcodeproj"),
            root.join("LinkedEvil.xcodeproj"),
        )
        .unwrap();
        let sym_proj_xml = r#"<Workspace version="1.0"><FileRef location="container:LinkedEvil.xcodeproj"/></Workspace>"#;
        let err1 = parse_xcworkspacedata_xml(sym_proj_xml, &ws, &root).unwrap_err();
        assert!(
            format!("{err1:#}").contains("outside"),
            "expected symlink escape rejection, got: {err1:#}"
        );

        // Intermediate directory symlink escaping workspace root (even to a non-existent child)
        std::os::unix::fs::symlink(&outside, root.join("EscapeDir")).unwrap();
        let sym_dir_xml = r#"<Workspace version="1.0"><FileRef location="group:EscapeDir/Missing.xcodeproj"/></Workspace>"#;
        let err2 = parse_xcworkspacedata_xml(sym_dir_xml, &ws, &root).unwrap_err();
        assert!(
            format!("{err2:#}").contains("outside"),
            "expected intermediate symlink escape rejection, got: {err2:#}"
        );
    }
}

#[cfg(unix)]
#[test]
fn parse_xcworkspace_confined_refuses_fifo_symlink_oversized_and_non_utf8() {
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. Valid normal contents.xcworkspacedata inside root parses cleanly.
    let ok_ws = root.join("Good.xcworkspace");
    fs::create_dir_all(&ok_ws).unwrap();
    fs::write(
        ok_ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:App.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let parsed = parse_xcworkspace_confined(&ok_ws, &root).unwrap();
    assert_eq!(parsed.projects, vec![root.join("App.xcodeproj")]);

    // 2. FIFO at contents.xcworkspacedata must fail immediately without blocking.
    let fifo_ws = root.join("Fifo.xcworkspace");
    fs::create_dir_all(&fifo_ws).unwrap();
    let fifo_data = fifo_ws.join("contents.xcworkspacedata");
    mkfifo(&fifo_data);

    let (fw, fr) = (fifo_ws.clone(), root.clone());
    let fifo_err = hang_guard(
        Duration::from_secs(30),
        "parse_xcworkspace_confined on FIFO",
        move || parse_xcworkspace_confined(&fw, &fr).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        fifo_err.contains("refusing non-regular contents.xcworkspacedata"),
        "{fifo_err}"
    );

    let fw2 = fifo_ws.clone();
    let fifo_err2 = hang_guard(
        Duration::from_secs(30),
        "parse_xcworkspace on FIFO",
        move || parse_xcworkspace(&fw2).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        fifo_err2.contains("refusing non-regular contents.xcworkspacedata"),
        "{fifo_err2}"
    );

    // 3. In-root leaf symlink at contents.xcworkspacedata must be refused.
    let sym_ws = root.join("Sym.xcworkspace");
    fs::create_dir_all(&sym_ws).unwrap();
    symlink(
        ok_ws.join("contents.xcworkspacedata"),
        sym_ws.join("contents.xcworkspacedata"),
    )
    .unwrap();
    let sym_err = format!(
        "{:#}",
        parse_xcworkspace_confined(&sym_ws, &root).unwrap_err()
    );
    assert!(
        sym_err.contains("refusing symlinked contents.xcworkspacedata"),
        "{sym_err}"
    );

    // 4. Escaping symlink at contents.xcworkspacedata must be refused.
    let ext_file = outside.join("external.xcworkspacedata");
    fs::write(&ext_file, r#"<Workspace version="1.0"/>"#).unwrap();
    let esc_ws = root.join("Esc.xcworkspace");
    fs::create_dir_all(&esc_ws).unwrap();
    symlink(&ext_file, esc_ws.join("contents.xcworkspacedata")).unwrap();
    assert!(parse_xcworkspace_confined(&esc_ws, &root).is_err());

    // 5. Oversized (> MAX_XCWORKSPACE_DATA_BYTES) sparse file must be refused before reading.
    let big_ws = root.join("Big.xcworkspace");
    fs::create_dir_all(&big_ws).unwrap();
    let big_f = fs::File::create(big_ws.join("contents.xcworkspacedata")).unwrap();
    big_f.set_len(MAX_XCWORKSPACE_DATA_BYTES + 1).unwrap();
    let big_err = format!(
        "{:#}",
        parse_xcworkspace_confined(&big_ws, &root).unwrap_err()
    );
    assert!(
        big_err.contains("refusing oversized contents.xcworkspacedata"),
        "{big_err}"
    );

    // 6. Non-UTF-8 bytes must be refused cleanly.
    let utf8_ws = root.join("BadUtf8.xcworkspace");
    fs::create_dir_all(&utf8_ws).unwrap();
    fs::write(utf8_ws.join("contents.xcworkspacedata"), [0xff, 0xfe, 0x00]).unwrap();
    let utf8_err = format!(
        "{:#}",
        parse_xcworkspace_confined(&utf8_ws, &root).unwrap_err()
    );
    assert!(
        utf8_err.contains("non-UTF8 contents.xcworkspacedata"),
        "{utf8_err}"
    );

    // 7. Mixed-case `Contents.xcworkspacedata` direct path preserves casing through
    //    `parse_xcworkspace` (including on case-sensitive Linux filesystems).
    let mixed_root = td.path().join("mixed_repo");
    let mixed_ws = mixed_root.join("MixedCase.xcworkspace");
    fs::create_dir_all(&mixed_ws).unwrap();
    let mixed_data = mixed_ws.join("Contents.xcworkspacedata");
    fs::write(
        &mixed_data,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:MixedApp.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let mixed_parsed = parse_xcworkspace(&mixed_data).unwrap();
    assert_eq!(
        mixed_parsed.projects,
        vec![mixed_root.join("MixedApp.xcodeproj")]
    );
}

#[test]
fn ignores_unconfined_non_container_file_refs_while_confining_containers_and_packages() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("SampleRepo");
    let outside = td.path().join("OutsideSecret");
    let ws = root.join("Sample.xcworkspace");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(root.join("Sample.xcodeproj")).unwrap();
    fs::write(outside.join("secret.xcconfig"), "SECRET = 1\n").unwrap();
    fs::write(outside.join("Notes.md"), "outside\n").unwrap();

    // Non-container IDE-navigator `<FileRef>` entries with stale developer absolute paths or `..`
    // (such as `.xctestplan`, `.md`, `.txt`, `.xcconfig`, `.json`, `.plist`) are ignored without
    // failing workspace parsing or entering `all_file_refs`, while confined in-root refs and
    // `.xcodeproj` entries remain parsed.
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:Sample.xcodeproj"></FileRef>
   <Group location="container:" name="Test Plans">
      <FileRef location="group:/Users/example/Code/sample-ios/UI Tests.xctestplan"></FileRef>
      <FileRef location="group:/Users/example/Code/sample-ios/Unit Tests.xctestplan"></FileRef>
      <FileRef location="group:Full Tests.xctestplan"></FileRef>
   </Group>
   <FileRef location="absolute:/Users/example/README.md"></FileRef>
   <FileRef location="group:../notes.txt"></FileRef>
   <FileRef location="group:/Users/example/Local.xcconfig"></FileRef>
   <FileRef location="group:/Users/example/Config.json"></FileRef>
   <FileRef location="group:/Users/example/Info.plist"></FileRef>
   <FileRef location="group:InRootHelper.swift"></FileRef>
</Workspace>
"#;
    let parsed = parse_xcworkspacedata_xml(xml, &ws, &root).unwrap();
    assert_eq!(parsed.projects, vec![root.join("Sample.xcodeproj")]);
    assert!(parsed.spm_packages.is_empty());
    assert_eq!(
        parsed.all_file_refs,
        vec![
            root.join("Sample.xcodeproj"),
            root.join("Full Tests.xctestplan"),
            root.join("InRootHelper.swift"),
        ]
    );

    // Build containers (`.xcodeproj`, `.xcworkspace`, SwiftPM `Package.swift` / `Package@swift-*.swift`,
    // extensionless or `.swift`-suffixed SwiftPM package directories such as `../GRDB.swift` and
    // `../R.swift`), unknown schemes, backslashes, and real NUL bytes must fail closed.
    let nul_xml = "<Workspace version=\"1.0\"><FileRef location=\"group:/Users/example/foo.xctestplan\0\"/></Workspace>";
    let must_reject = [
        r#"<Workspace version="1.0"><FileRef location="group:/Users/example/Evil.xcodeproj"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:../Outside.xcodeproj"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:/Users/example/Nested.xcworkspace"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:../OutsidePkg"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:/Users/example/OutsidePkg"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:../GRDB.swift"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:../R.swift"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:/Users/example/GRDB.swift"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:/Users/example/OutsidePkg/Package.swift"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:../OutsidePkg/Package@swift-5.9.swift"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="developer:README.md"/></Workspace>"#,
        r#"<Workspace version="1.0"><FileRef location="group:/Users/example/sub\bad.xcconfig"/></Workspace>"#,
        nul_xml,
    ];
    for bad in must_reject {
        assert!(
            parse_xcworkspacedata_xml(bad, &ws, &root).is_err(),
            "expected strict confinement failure for FileRef: {bad:?}"
        );
    }

    // In-root symlinks escaping `confine_root` must NEVER be swallowed even when their leaf
    // matches an allowlisted non-container extension (`.xcconfig` or `.md`).
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            outside.join("secret.xcconfig"),
            root.join("Escape.xcconfig"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, root.join("EscapeDir")).unwrap();
        for sym_xml in [
            r#"<Workspace version="1.0"><FileRef location="group:Escape.xcconfig"/></Workspace>"#,
            r#"<Workspace version="1.0"><FileRef location="group:EscapeDir/Notes.md"/></Workspace>"#,
        ] {
            let err = parse_xcworkspacedata_xml(sym_xml, &ws, &root).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("OutsideSecret")
                    && (msg.contains("symlink") || msg.contains("resolves outside")),
                "expected symlink-escape error for {sym_xml}, got: {msg}"
            );
        }
    }
}
