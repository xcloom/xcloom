use super::*;
use std::time::{Duration, UNIX_EPOCH};

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

const VIEW: &str = "import SwiftUI\nstruct Card: View {\n    var body: some View {\n        Text(\"hi\")\n    }\n}\n";

#[test]
fn sync_rewrites_swiftui_bodies_clones_the_rest_and_skips_build_state() {
    let td = tempfile::tempdir().unwrap();
    let (repo, stage) = (td.path().join("repo"), td.path().join("stage/r1"));
    write(&repo, "App/Card.swift", VIEW);
    write(&repo, "App/Model.swift", "struct Model { let id: Int }\n");
    write(&repo, "App.xcodeproj/project.pbxproj", "// pbx\n");
    write(&repo, ".git/HEAD", "ref: refs/heads/main\n");
    write(&repo, ".build/debug/junk", "x");
    write(&repo, ".xcloom/hot-session.json", "{}");

    let sync = sync_into(&repo, &stage, SyncScope::All).unwrap();
    assert_eq!(
        sync,
        StageSync {
            written: 3,
            removed: 0,
            rewritten_files: 1
        }
    );
    let staged = fs::read_to_string(stage.join("App/Card.swift")).unwrap();
    assert!(
        staged.contains("var body: AnyView") && staged.contains("AnyView(Group {"),
        "{staged}"
    );
    // The rewrite keeps every line where it was, so diagnostics keep their line numbers.
    assert_eq!(staged.lines().count(), VIEW.lines().count());
    assert_eq!(
        fs::read_to_string(stage.join("App/Model.swift")).unwrap(),
        "struct Model { let id: Int }\n"
    );
    assert!(stage.join("App.xcodeproj/project.pbxproj").is_file());
    assert!(!stage.join(".build").exists() && !stage.join(".xcloom").exists());
    // The user's file is untouched.
    assert_eq!(
        fs::read_to_string(repo.join("App/Card.swift")).unwrap(),
        VIEW
    );
    #[cfg(unix)]
    assert!(fs::symlink_metadata(stage.join(".git"))
        .unwrap()
        .file_type()
        .is_symlink());

    // Nothing changed: nothing is written.
    assert_eq!(sync_into(&repo, &stage, SyncScope::All).unwrap().written, 0);

    // An edit, a new file and a deletion.
    // The edit changes the size, so it is seen whatever the clock resolution.
    write(
        &repo,
        "App/Card.swift",
        &VIEW.replace("Text(\"hi\")", "VStack { Text(\"hi\") }"),
    );
    write(&repo, "App/New.swift", "enum Mode { case a }\n");
    fs::remove_file(repo.join("App/Model.swift")).unwrap();
    let sync = sync_into(&repo, &stage, SyncScope::All).unwrap();
    assert_eq!(
        sync,
        StageSync {
            written: 2,
            removed: 1,
            rewritten_files: 1
        }
    );
    assert!(fs::read_to_string(stage.join("App/Card.swift"))
        .unwrap()
        .contains("VStack"));
    assert!(!stage.join("App/Model.swift").exists());
}

#[test]
fn a_swift_file_the_rewrite_cannot_parse_is_cloned_unchanged() {
    let td = tempfile::tempdir().unwrap();
    let (repo, stage) = (td.path().join("repo"), td.path().join("stage/r2"));
    let broken = "struct Card: View {\n    var body: some View {\n        Text(\"unclosed\"\n";
    write(&repo, "Card.swift", broken);
    let sync = sync_into(&repo, &stage, SyncScope::All).unwrap();
    assert_eq!(sync.rewritten_files, 0);
    assert_eq!(
        fs::read_to_string(stage.join("Card.swift")).unwrap(),
        broken
    );
}

#[test]
fn mirror_paths_and_messages_map_between_repo_and_stage() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let stage = td.path().join("stage/r3");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(&stage).unwrap();
    let repo_c = fs::canonicalize(&repo).unwrap();
    let stage_c = fs::canonicalize(&stage).unwrap();
    assert_eq!(
        mirror_path(&repo, &stage_c, Path::new("App/Card.swift")),
        Some(stage_c.join("App/Card.swift"))
    );
    assert_eq!(
        mirror_path(&repo, &stage_c, Path::new("/elsewhere/X.swift")),
        None
    );
    let msg = format!(
        "{}/App/Card.swift:4:9: error: cannot find 'Txt'",
        stage_c.display()
    );
    assert_eq!(
        unmirror_text(&msg, &stage_c, &repo),
        format!(
            "{}/App/Card.swift:4:9: error: cannot find 'Txt'",
            repo_c.display()
        )
    );
}

#[test]
fn patches_follow_the_newer_hot_index() {
    let t = |s| Some(UNIX_EPOCH + Duration::from_secs(s));
    assert!(prefer_mirror_index(t(20), t(10)));
    assert!(prefer_mirror_index(t(10), t(10)));
    assert!(
        !prefer_mirror_index(t(10), t(20)),
        "an `xcloom run` build from the repo is newer"
    );
    assert!(prefer_mirror_index(t(10), None));
    assert!(!prefer_mirror_index(None, t(10)));
    assert!(!prefer_mirror_index(None, None));
}

#[test]
fn a_file_replaced_by_a_directory_and_emptied_directories_are_handled() {
    let td = tempfile::tempdir().unwrap();
    let (repo, stage) = (td.path().join("repo"), td.path().join("stage/r4"));
    write(&repo, "Res/data", "flat");
    write(&repo, "Old/Deep/Gone.swift", "struct Gone {}\n");
    sync_into(&repo, &stage, SyncScope::All).unwrap();
    fs::remove_file(repo.join("Res/data")).unwrap();
    write(&repo, "Res/data/inner.json", "{}");
    fs::remove_dir_all(repo.join("Old")).unwrap();
    let sync = sync_into(&repo, &stage, SyncScope::All).unwrap();
    assert_eq!((sync.written, sync.removed), (1, 2));
    assert_eq!(
        fs::read_to_string(stage.join("Res/data/inner.json")).unwrap(),
        "{}"
    );
    assert!(
        !stage.join("Old").exists(),
        "emptied directories are removed"
    );
    // No temporaries are left in the mirror.
    let leftovers = walk_sources(&stage, SyncScope::All).unwrap();
    assert!(
        leftovers
            .keys()
            .all(|k| !k.to_string_lossy().contains(".xos-")),
        "{leftovers:?}"
    );
}

#[test]
fn third_party_swift_is_cloned_unchanged_and_skipped_before_patches() {
    let td = tempfile::tempdir().unwrap();
    let (repo, stage) = (td.path().join("repo"), td.path().join("stage/r5"));
    write(&repo, "App/Card.swift", VIEW);
    write(&repo, "Pods/Lib/LibView.swift", VIEW);
    let sync = sync_into(&repo, &stage, SyncScope::All).unwrap();
    assert_eq!(sync.rewritten_files, 1);
    assert_eq!(
        fs::read_to_string(stage.join("Pods/Lib/LibView.swift")).unwrap(),
        VIEW
    );
    // A patch-time sync neither walks third-party code nor drops its mirror copy.
    write(
        &repo,
        "Pods/Lib/LibView.swift",
        &format!("{VIEW}// edited\n"),
    );
    let sync = sync_into(&repo, &stage, SyncScope::FirstParty).unwrap();
    assert_eq!((sync.written, sync.removed), (0, 0));
    assert_eq!(
        fs::read_to_string(stage.join("Pods/Lib/LibView.swift")).unwrap(),
        VIEW
    );
    // An unchanged sync does not rewrite the manifest.
    let manifest = manifest_path(&stage);
    let before = fs::metadata(&manifest).unwrap().modified().unwrap();
    sync_into(&repo, &stage, SyncScope::FirstParty).unwrap();
    assert_eq!(fs::metadata(&manifest).unwrap().modified().unwrap(), before);
}

#[test]
fn a_repo_build_retires_the_mirror_index_unless_they_share_a_work_dir() {
    let (repo, mirror) = (
        Path::new("/dd/repo/direct-build"),
        Path::new("/dd/mirror/direct-build"),
    );
    assert_eq!(
        mirror_index_to_retire(repo, mirror),
        Some(PathBuf::from("/dd/mirror/direct-build/hot-index.json"))
    );
    assert_eq!(mirror_index_to_retire(repo, repo), None);
}

#[test]
fn mirror_paths_survive_deleted_files() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("App")).unwrap();
    let stage = td.path().join("stage");
    // The file does not exist; the path is given through the non-canonical temp dir.
    assert_eq!(
        mirror_path(&repo, &stage, &repo.join("App/Gone.swift")),
        Some(stage.join("App/Gone.swift"))
    );
}

#[test]
fn a_react_native_ios_folder_is_not_mirrored() {
    let td = tempfile::tempdir().unwrap();
    let ios = td.path().join("app/ios");
    fs::create_dir_all(&ios).unwrap();
    let native = opaque_stage_applies(&ios);
    fs::create_dir_all(td.path().join("app/node_modules")).unwrap();
    assert!(!opaque_stage_applies(&ios), "the parent holds node_modules");
    // Without it the answer only depends on the environment switches.
    fs::remove_dir_all(td.path().join("app/node_modules")).unwrap();
    assert_eq!(opaque_stage_applies(&ios), native);
}
