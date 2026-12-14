use super::*;
use std::fs;
use std::path::Path;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

#[test]
fn local_pipeline_dir_overrides_isolate_derived_data_and_work_dirs() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path().join("cache");
    let custom_dd = td.path().join("run_1/derived-data-base");
    let custom_work = td.path().join("run_1/local-work-base");

    let (l1, dd, work, lock) = resolve_local_pipeline_dirs_with_overrides(
        &cache_base,
        "repo123",
        false,
        None,
        Some(custom_dd.clone()),
        Some(custom_work.clone()),
    );
    assert_eq!(l1, cache_base.join("cas-l1"));
    assert_eq!(dd, custom_dd);
    assert_eq!(work, custom_work);
    assert_eq!(lock, td.path().join("run_1/local-work-base.lock"));
    assert!(
        !lock.starts_with(&work),
        "lock file must be a sibling of work_dir"
    );

    let (_ul1, udd, uwork, ulock) = resolve_local_pipeline_dirs_with_overrides(
        &cache_base,
        "repo123",
        true,
        None,
        Some(custom_dd.clone()),
        Some(custom_work.clone()),
    );
    assert_eq!(udd, custom_dd.join("untrusted"));
    assert_eq!(uwork, custom_work.join("untrusted"));
    assert_eq!(ulock, custom_work.join("untrusted.lock"));
    assert!(!ulock.starts_with(&uwork));
}

#[test]
fn resolve_local_build_platform_defaults_debug_build_to_simulator_or_macos() {
    let td = tempfile::tempdir().unwrap();
    let ios_repo = td.path().join("ios_app");
    fs::create_dir_all(ios_repo.join("Demo.xcodeproj")).unwrap();
    fs::write(
        ios_repo.join("Demo.xcodeproj/project.pbxproj"),
        "SDKROOT = iphoneos;\n",
    )
    .unwrap();

    assert_eq!(
        resolve_local_build_platform("", None, "build", false, Some(&ios_repo)),
        Ok(ApplePlatform::IosSimulator)
    );
    assert_eq!(
        resolve_local_build_platform("", Some(""), "build", false, Some(&ios_repo)),
        Ok(ApplePlatform::IosSimulator)
    );
    // Device signing flags or archive/testflight stay on `ios`
    assert_eq!(
        resolve_local_build_platform("", None, "build", true, Some(&ios_repo)),
        Ok(ApplePlatform::Ios)
    );
    assert_eq!(
        resolve_local_build_platform("", None, "archive", false, Some(&ios_repo)),
        Ok(ApplePlatform::Ios)
    );
    assert_eq!(
        resolve_local_build_platform("", None, "testflight", false, Some(&ios_repo)),
        Ok(ApplePlatform::Ios)
    );
    // Explicit CLI flag or `.xcloom.json` always wins
    assert_eq!(
        resolve_local_build_platform("ios", None, "build", false, Some(&ios_repo)),
        Ok(ApplePlatform::Ios)
    );
    assert_eq!(
        resolve_local_build_platform("", Some("ios"), "build", false, Some(&ios_repo)),
        Ok(ApplePlatform::Ios)
    );

    let mac_repo = td.path().join("mac_app");
    fs::create_dir_all(mac_repo.join("MacDemo.xcodeproj")).unwrap();
    fs::write(
        mac_repo.join("MacDemo.xcodeproj/project.pbxproj"),
        "SDKROOT = macosx;\nMACOSX_DEPLOYMENT_TARGET = 15.0;\n",
    )
    .unwrap();
    assert_eq!(
        resolve_local_build_platform("", None, "build", false, Some(&mac_repo)),
        Ok(ApplePlatform::MacOs)
    );

    let spm_repo = td.path().join("spm_pkg");
    fs::create_dir_all(&spm_repo).unwrap();
    fs::write(
        spm_repo.join("Package.swift"),
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"Demo\")\n",
    )
    .unwrap();
    assert_eq!(
        resolve_local_build_platform("", None, "build", false, Some(&spm_repo)),
        Ok(ApplePlatform::MacOs)
    );
    assert_eq!(
        resolve_local_build_platform("ios-simulator", None, "build", false, Some(&spm_repo)),
        Ok(ApplePlatform::IosSimulator)
    );
    // An unknown name is an error, never a silent iOS device build.
    let err = resolve_local_build_platform("ios-simualtor", None, "build", false, Some(&ios_repo))
        .unwrap_err();
    assert_eq!(err.suggestion, Some("ios-simulator"));
    assert!(
        resolve_local_build_platform("", Some("banana"), "archive", false, Some(&ios_repo))
            .is_err()
    );
}

#[test]
fn standalone_spm_resolved_lookup_and_shared_snapshot_publish_work_across_worktrees() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("monorepo");
    let pkg_a = root.join("Packages/CoreEngine");
    let pkg_b = root.join("Packages/Contracts");
    let parent_pr =
        root.join("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(&pkg_a).unwrap();
    fs::create_dir_all(&pkg_b).unwrap();
    fs::create_dir_all(parent_pr.parent().unwrap()).unwrap();
    fs::write(
        &parent_pr,
        "{\"version\":2,\"pins\":[{\"identity\":\"parent\"}]}\n",
    )
    .unwrap();
    let own_pr = pkg_a.join("Package.resolved");
    fs::write(
        &own_pr,
        "{\"version\":2,\"pins\":[{\"identity\":\"own\"}]}\n",
    )
    .unwrap();

    // Direct `Package.resolved` wins; absent own file falls back to enclosing `.xcodeproj` `Package.resolved`.
    assert_eq!(
        worktree_cache::standalone_spm_package_resolved_path(&pkg_a, &root),
        Some(fs::canonicalize(&own_pr).unwrap())
    );
    assert_eq!(
        worktree_cache::standalone_spm_package_resolved_path(&pkg_b, &root),
        Some(fs::canonicalize(&parent_pr).unwrap())
    );

    // Atomic publish into shared store makes snapshot immediately reusable across worktrees.
    let cache_base = td.path().join("cache");
    let staging = td.path().join("staging");
    fs::create_dir_all(staging.join("checkouts/DemoDep")).unwrap();
    fs::write(staging.join("checkouts/DemoDep/Package.swift"), "// dep\n").unwrap();
    let key = worktree_cache::expected_spm_snapshot_key(Some(&own_pr), "16C5032a")
        .unwrap()
        .unwrap();
    let snap = worktree_cache::publish_source_packages_dir_for_key(&cache_base, &staging, &key)
        .expect("publish standalone snapshot");
    assert!(worktree_cache::is_complete_spm_snapshot(&snap));
    assert!(snap.join("checkouts/DemoDep/Package.swift").is_file());
}

#[cfg(unix)]
#[test]
fn resolve_standalone_spm_to_shared_snapshot_is_readonly_and_honors_parent_package_resolved() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("monorepo");
    let sibling = root.join("Packages/Sibling");
    let pkg_parent_pin = root.join("Packages/UsesParentPins");
    let parent_pr =
        root.join("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(&sibling).unwrap();
    fs::create_dir_all(&pkg_parent_pin).unwrap();
    fs::create_dir_all(parent_pr.parent().unwrap()).unwrap();
    fs::write(sibling.join("Package.swift"), "// sibling\n").unwrap();
    fs::write(
        pkg_parent_pin.join("Package.swift"),
        "// uses parent pins\n",
    )
    .unwrap();
    let parent_pr_body = "{\"pins\":[{\"identity\":\"pinned-dep\",\"state\":{\"version\":\"1.2.3\"}}],\"version\":2}\n";
    fs::write(&parent_pr, parent_pr_body).unwrap();

    // Fake toolchain `swift` verifying mirror staging, parent pins, `--force-resolved-versions`,
    // sibling symlink visibility, and non-mutation of source tree.
    let fake_dev = td.path().join("FakeDev");
    let fake_swift = fake_dev.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swift");
    fs::create_dir_all(fake_swift.parent().unwrap()).unwrap();
    let log_file = td.path().join("swift_args.log");
    xcloom_test_support::write_cached_stub_script(
        &fake_swift,
        &format!(
            r#"#!/bin/sh
set -e
printf '%s\n' "$@" > "{log}"
PKG_PATH=""
SCRATCH_PATH=""
FORCE=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --package-path) PKG_PATH="$2"; shift 2 ;;
    --scratch-path) SCRATCH_PATH="$2"; shift 2 ;;
    --force-resolved-versions) FORCE=1; shift ;;
    *) shift ;;
  esac
done
mkdir -p "$SCRATCH_PATH/checkouts/PinnedDep"
printf '// pinned\n' > "$SCRATCH_PATH/checkouts/PinnedDep/Package.swift"
if [ "$FORCE" -eq 1 ]; then
  # Verify parent Package.resolved was staged into mirror and sibling package is reachable.
  test -f "$PKG_PATH/Package.resolved"
  test -f "$PKG_PATH/../Sibling/Package.swift"
  cp "$PKG_PATH/Package.resolved" "$SCRATCH_PATH/seen_resolved.json"
else
  # Simulate unpinned `swift package resolve` writing Package.resolved inside `--package-path`.
  printf '{{"pins":[{{"identity":"fresh-dep"}}],"version":2}}\n' > "$PKG_PATH/Package.resolved"
fi
"#,
            log = log_file.display()
        ),
    );

    let cache_base = td.path().join("cache");
    // Case 1: Parent `App.xcodeproj/.../Package.resolved` exists; `pkg_parent_pin/Package.resolved` does NOT.
    let snap1 = super::spm_resolve::resolve_standalone_spm_to_shared_snapshot(
        &pkg_parent_pin,
        &root,
        &cache_base,
        Some(&fake_dev),
        "16C5032a",
        std::time::Duration::from_secs(30),
    )
    .expect("resolve with parent Package.resolved must succeed");
    assert!(
        !pkg_parent_pin.join("Package.resolved").exists(),
        "source package must stay 100% read-only (no Package.resolved created)"
    );
    let expected_key1 = worktree_cache::expected_spm_snapshot_key(Some(&parent_pr), "16C5032a")
        .unwrap()
        .unwrap();
    assert_eq!(
        snap1.file_name().and_then(|s| s.to_str()),
        Some(expected_key1.as_str()),
        "snapshot must be published under parent Package.resolved key"
    );
    assert_eq!(
        fs::read_to_string(snap1.join("seen_resolved.json")).unwrap(),
        parent_pr_body,
        "parent Package.resolved pins must be staged into mirror and enforced"
    );
    assert!(
        !snap1.join(".pkg-mirror").exists(),
        "staging mirror must not leak into published snapshot"
    );
    let args1 = fs::read_to_string(&log_file).unwrap();
    assert!(
        args1.contains("--force-resolved-versions"),
        "parent Package.resolved must pass --force-resolved-versions: {args1}"
    );

    // Case 2: Standalone package with NO Package.resolved anywhere must ALSO stay 100% read-only!
    let pkg_unpinned = td.path().join("unpinned_repo");
    fs::create_dir_all(&pkg_unpinned).unwrap();
    fs::write(pkg_unpinned.join("Package.swift"), "// unpinned\n").unwrap();
    let snap2 = super::spm_resolve::resolve_standalone_spm_to_shared_snapshot(
        &pkg_unpinned,
        &pkg_unpinned,
        &cache_base,
        Some(&fake_dev),
        "16C5032a",
        std::time::Duration::from_secs(30),
    )
    .expect("resolve without any Package.resolved must succeed");
    assert!(
        !pkg_unpinned.join("Package.resolved").exists(),
        "unpinned source package must NOT be mutated by swift package resolve"
    );
    assert!(snap2.join("checkouts/PinnedDep/Package.swift").is_file());
    let args2 = fs::read_to_string(&log_file).unwrap();
    assert!(
        !args2.contains("--force-resolved-versions"),
        "unpinned resolve must not pass --force-resolved-versions: {args2}"
    );
}

#[test]
fn bump_archive_short_version_updates_app_extension_and_archive_root_plist() {
    let td = tempfile::tempdir().unwrap();
    let arch = td.path().join("Demo.xcarchive");
    let app = arch.join("Products/Applications/Demo.app");
    let ext = app.join("PlugIns/Widget.appex");
    fs::create_dir_all(&ext).unwrap();

    let write_info = |dir: &Path, bid: &str, ver: &str| {
        let mut d = plist::Dictionary::new();
        d.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        d.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String(ver.into()),
        );
        d.insert("CFBundleVersion".into(), plist::Value::String("42".into()));
        xcloom_core::plist_ext::write_plist_with_format(
            &dir.join("Info.plist"),
            &d,
            xcloom_core::plist_ext::PlistFormat::Xml,
        )
        .unwrap();
    };
    write_info(&app, "com.example.demo", "1.0.2");
    write_info(&ext, "com.example.demo.widget", "1.0.2");

    let mut root_props = plist::Dictionary::new();
    root_props.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0.2".into()),
    );
    let mut root_dict = plist::Dictionary::new();
    root_dict.insert(
        "ApplicationProperties".into(),
        plist::Value::Dictionary(root_props),
    );
    xcloom_core::plist_ext::write_plist_with_format(
        &arch.join("Info.plist"),
        &root_dict,
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();

    let count = super::xcodebuild::bump_archive_short_version(&arch, "1.0.2", "1.0.3").unwrap();
    assert_eq!(count, 2);

    let (app_pl, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    assert_eq!(
        app_pl
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("1.0.3")
    );
    let (ext_pl, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&ext.join("Info.plist")).unwrap();
    assert_eq!(
        ext_pl
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("1.0.3")
    );
    let (root_pl, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&arch.join("Info.plist")).unwrap();
    assert_eq!(
        root_pl
            .get("ApplicationProperties")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("CFBundleShortVersionString"))
            .and_then(|v| v.as_string()),
        Some("1.0.3")
    );
}

#[test]
fn prepare_local_project_generator_tracks_new_swift_files_and_respects_untrusted_pr() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::write(repo.join("project.yml"), "name: Demo\n").unwrap();
    fs::write(repo.join("Tests/BaseTests.swift"), "final class Base {}\n").unwrap();
    fs::write(
            repo.join("scripts/gen.sh"),
            "#!/bin/sh\nset -e\nmkdir -p Demo.xcodeproj\nls Tests/*.swift | sort > Demo.xcodeproj/project.pbxproj\nprintf '%s\\n' \"$DEVELOPER_DIR\" > gen-dev-dir.txt\necho run >> gen-runs.log\n",
        )
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            repo.join("scripts/gen.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let cfg = XCLoomRepoConfig {
        project_generator: "/bin/sh scripts/gen.sh".into(),
        project: "Demo.xcodeproj".into(),
        ..Default::default()
    };

    // 1. Cold run generates `.xcodeproj`, propagates `developer_dir_override`, and writes `.xcloom-gen-stamp`.
    let fake_dev = td.path().join("XcodeFake.app/Contents/Developer");
    let pending = || {
        super::test_project_generation_pending(&repo, Some(&cfg), Some(fake_dev.as_path())).unwrap()
    };
    assert!(pending());
    assert!(!repo.join("gen-runs.log").exists());
    let r1 = prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "test",
        Some(fake_dev.as_path()),
        false,
        false,
        true,
    )
    .unwrap();
    assert!(r1.ran);
    assert!(r1.warning.is_none());
    let pbx1 = fs::read_to_string(repo.join("Demo.xcodeproj/project.pbxproj")).unwrap();
    assert!(pbx1.contains("BaseTests.swift"));
    assert_eq!(
        fs::read_to_string(repo.join("gen-dev-dir.txt"))
            .unwrap()
            .trim(),
        fake_dev.to_string_lossy()
    );

    // 2. Editing the body of an existing `.swift` file skips regeneration (preserving mtime).
    fs::write(
        repo.join("Tests/BaseTests.swift"),
        "final class Base { let v = 2 }\n",
    )
    .unwrap();
    let r2 = prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "test",
        Some(fake_dev.as_path()),
        false,
        false,
        true,
    )
    .unwrap();
    assert!(!r2.ran);
    assert!(r2.skipped_fresh);
    assert!(!pending());
    assert!(r2.warning.is_none());

    // 3. Adding a new `.swift` test file WITHOUT touching `project.yml` MUST regenerate.
    fs::write(
        repo.join("Tests/NewFailTest.swift"),
        "final class NewFailTest {}\n",
    )
    .unwrap();
    assert!(pending());
    assert_eq!(
        fs::read_to_string(repo.join("gen-runs.log"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    let r3 = prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "test",
        Some(fake_dev.as_path()),
        false,
        false,
        true,
    )
    .unwrap();
    assert!(r3.ran, "new .swift file must invalidate .xcloom-gen-stamp");
    assert!(r3.warning.is_none());
    let pbx3 = fs::read_to_string(repo.join("Demo.xcodeproj/project.pbxproj")).unwrap();
    assert!(pbx3.contains("NewFailTest.swift"), "{pbx3}");

    // 4. Touching `project.yml` mtime past `project.pbxproj` never emits a bogus "set project_generator" hint.
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
    fs::File::options()
        .write(true)
        .open(repo.join("project.yml"))
        .unwrap()
        .set_modified(future)
        .unwrap();
    let r4 = prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "build",
        Some(fake_dev.as_path()),
        false,
        false,
        true,
    )
    .unwrap();
    assert!(!r4.ran);
    assert!(r4.warning.is_none());

    // 5. Under `--untrusted-pr`, generator is NEVER executed and stale warning accurately cites `--untrusted-pr`.
    let runs_before = fs::read_to_string(repo.join("gen-runs.log"))
        .unwrap()
        .lines()
        .count();
    let r5 = prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "test",
        Some(fake_dev.as_path()),
        true,
        false,
        true,
    )
    .unwrap();
    assert!(!r5.ran);
    let runs_after = fs::read_to_string(repo.join("gen-runs.log"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(runs_before, runs_after);
    let w5 = r5
        .warning
        .expect("stale warning expected under untrusted-pr");
    assert!(w5.contains("--untrusted-pr"), "{w5}");
    assert!(!w5.contains("set \"project_generator\""), "{w5}");
}

#[test]
fn preview_recognizes_an_explicit_nested_project_without_invoking_its_generator() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    let developer = repo.join("Test.app/Contents/Developer");
    let cfg = XCLoomRepoConfig {
        project: "Apps/Client/Client.xcodeproj".into(),
        project_generator: "mkdir -p Apps/Client/Client.xcodeproj && echo '{}' > Apps/Client/Client.xcodeproj/project.xcproj".into(),
        ..Default::default()
    };
    let pending =
        || super::test_project_generation_pending(repo, Some(&cfg), Some(&developer)).unwrap();
    let project = repo.join(&cfg.project).join("project.xcproj");
    assert!(pending());
    assert!(!project.exists());
    assert!(
        prepare_local_project_generator(
            repo,
            Some(&cfg),
            "test",
            Some(&developer),
            false,
            false,
            true
        )
        .unwrap()
        .ran
    );
    assert!(!pending());
    fs::write(&project, "restored").unwrap();
    assert!(pending());
    assert_eq!(fs::read_to_string(&project).unwrap(), "restored");
}
