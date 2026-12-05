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
