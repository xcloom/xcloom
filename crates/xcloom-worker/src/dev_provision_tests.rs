use super::*;
use tempfile::TempDir;

#[test]
fn discovers_project_yml_main_app_extensions_watch_and_manual_checklist() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Widget")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct AppMain {}\n").unwrap();
    fs::write(repo.join("Widget/Widget.swift"), "struct WidgetMain {}\n").unwrap();
    fs::write(
            repo.join("App.entitlements"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>group.com.acme.sky</string></array>
  <key>com.apple.developer.icloud-container-identifiers</key>
  <array><string>iCloud.com.acme.sky</string></array>
  <key>com.apple.developer.associated-domains</key>
  <array><string>applinks:sky.acme.com</string></array>
  <key>com.apple.developer.applesignin</key>
  <array><string>Default</string></array>
  <key>aps-environment</key>
  <string>development</string>
</dict></plist>"#,
        )
        .unwrap();
    fs::write(
            repo.join("Widget.entitlements"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>group.com.acme.sky</string></array>
</dict></plist>"#,
        )
        .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: Sky
targets:
  Sky:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - target: SkyWidgets
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.sky
        DEVELOPMENT_TEAM: TEAM123456
        CODE_SIGN_ENTITLEMENTS: App.entitlements
  SkyWidgets:
    type: app-extension
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Widget]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.sky.widgets
        CODE_SIGN_ENTITLEMENTS: Widget.entitlements
"#,
    )
    .unwrap();

    let disc = discover_dev_provision_targets(repo, None, ".dev").unwrap();
    assert_eq!(disc.source_kind, "project_yml");
    assert_eq!(disc.team_id.as_deref(), Some("TEAM123456"));
    assert_eq!(
        disc.dev_bundle_ids(),
        vec!["com.acme.sky.dev", "com.acme.sky.dev.widgets"]
    );

    let checklist = disc.manual_checklist(true);
    let cats: Vec<&str> = checklist.iter().map(|i| i.category.as_str()).collect();
    assert_eq!(
        cats,
        vec![
            "app_groups",
            "icloud_containers",
            "associated_domains",
            "sign_in_with_apple",
            "push_notifications",
            "free_apple_id_account",
        ]
    );
    let ag = checklist
        .iter()
        .find(|i| i.category == "app_groups")
        .unwrap();
    assert_eq!(
        ag.bundle_ids,
        vec!["com.acme.sky.dev", "com.acme.sky.dev.widgets"]
    );
    assert_eq!(ag.identifiers, vec!["group.com.acme.sky"]);
    assert!(ag.detail.contains("group.com.acme.sky.dev"));
    let icloud = checklist
        .iter()
        .find(|i| i.category == "icloud_containers")
        .unwrap();
    assert_eq!(icloud.bundle_ids, vec!["com.acme.sky.dev"]);
    assert_eq!(icloud.identifiers, vec!["iCloud.com.acme.sky"]);
    let aasa = checklist
        .iter()
        .find(|i| i.category == "associated_domains")
        .unwrap();
    assert_eq!(aasa.identifiers, vec!["applinks:sky.acme.com"]);
}

#[test]
fn discovers_app_bundle_with_nested_appex_and_rejects_symlinks() {
    let td = TempDir::new().unwrap();
    let app = td.path().join("Demo.app");
    let ext = app.join("PlugIns/Share.appex");
    fs::create_dir_all(&ext).unwrap();
    fs::write(
            app.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.acme.demo</string>
  <key>CFBundleExecutable</key><string>Demo</string>
</dict></plist>"#,
        )
        .unwrap();
    fs::write(
            ext.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.acme.demo.share</string>
  <key>CFBundleExecutable</key><string>Share</string>
</dict></plist>"#,
        )
        .unwrap();
    fs::write(
            app.join("archived-expanded-entitlements.xcent"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>aps-environment</key><string>development</string>
</dict></plist>"#,
        )
        .unwrap();

    let disc = discover_dev_provision_targets(&app, None, ".dev").unwrap();
    assert_eq!(disc.source_kind, "app_bundle");
    assert_eq!(
        disc.dev_bundle_ids(),
        vec!["com.acme.demo.dev", "com.acme.demo.dev.share"]
    );
    let ents = disc.entitlements_by_dev_bundle_id();
    assert!(ents["com.acme.demo.dev"].contains_key("aps-environment"));

    // Symlinked --dev-for path must be refused.
    let link = td.path().join("Link.app");
    std::os::unix::fs::symlink(&app, &link).unwrap();
    let err = discover_dev_provision_targets(&link, None, ".dev")
        .unwrap_err()
        .to_string();
    assert!(err.contains("symlink"), "{err}");

    // Invalid suffix must be refused.
    assert!(validate_dev_bundle_id_suffix("").is_err());
    assert!(validate_dev_bundle_id_suffix("dev").is_err());
    assert!(validate_dev_bundle_id_suffix(".dev bad").is_err());
}

#[test]
fn repo_with_root_info_plist_is_not_misclassified_and_xcarchive_is_rejected() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("MyRepo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct AppMain {}\n").unwrap();
    // Root Info.plist in a repo must NEVER trigger .app bundle classification.
    fs::write(
            repo.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.wrong.root</string></dict></plist>"#,
        )
        .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: RealApp
targets:
  RealApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.realapp
"#,
    )
    .unwrap();
    assert!(!is_app_bundle_dir(&repo));
    let disc = discover_dev_provision_targets(&repo, None, ".dev").unwrap();
    assert_eq!(disc.source_kind, "project_yml");
    assert_eq!(disc.dev_bundle_ids(), vec!["com.acme.realapp.dev"]);

    // .xcarchive directory must be rejected explicitly (not misclassified as .app).
    let xcarchive = td.path().join("Demo.xcarchive");
    fs::create_dir_all(&xcarchive).unwrap();
    fs::write(
            xcarchive.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.acme.arch</string></dict></plist>"#,
        )
        .unwrap();
    assert!(!is_app_bundle_dir(&xcarchive));
    let err = discover_dev_provision_targets(&xcarchive, None, ".dev")
        .unwrap_err()
        .to_string();
    assert!(err.contains("xcarchive"), "{err}");
}

#[test]
fn relative_paths_direct_xcodeproj_and_sub_repo_resolve_entitlements_cleanly() {
    // Direct relative container name in CWD must resolve its repo root to `.` (never itself).
    assert_eq!(
        resolve_container_repo_root(Path::new("MyApp.xcodeproj")),
        PathBuf::from(".")
    );
    assert_eq!(
        resolve_container_repo_root(Path::new("MyApp.xcworkspace")),
        PathBuf::from(".")
    );
    assert_eq!(
        resolve_container_repo_root(Path::new("sub/MyApp.xcodeproj")),
        PathBuf::from("sub")
    );

    // Construct a real relative path (`../../...`) from current_dir to a temp repo with
    // relative CODE_SIGN_ENTITLEMENTS so `parse_project_for_dev_discovery` exercises canonical
    // repo_root + proj_canon without mutating process-wide CWD.
    let td = TempDir::new().unwrap();
    let sub_repo = td.path().join("sub/repo");
    fs::create_dir_all(sub_repo.join("Sources")).unwrap();
    fs::write(sub_repo.join("Sources/App.swift"), "struct AppMain {}\n").unwrap();
    fs::write(
        sub_repo.join("App.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>aps-environment</key><string>development</string></dict></plist>"#,
    )
    .unwrap();
    fs::write(
        sub_repo.join("project.yml"),
        r#"name: RelDemo
targets:
  RelDemo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.reldemo
        CODE_SIGN_ENTITLEMENTS: App.entitlements
"#,
    )
    .unwrap();

    let cwd = fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
    let abs_sub = fs::canonicalize(&sub_repo).unwrap();
    let mut rel = PathBuf::new();
    for _ in cwd.components().skip(1) {
        rel.push("..");
    }
    for c in abs_sub.components().skip(1) {
        rel.push(c.as_os_str());
    }
    assert!(
        rel.is_relative(),
        "path must be relative: {}",
        rel.display()
    );

    let disc = discover_dev_provision_targets(&rel, None, ".dev").unwrap();
    assert_eq!(disc.dev_bundle_ids(), vec!["com.acme.reldemo.dev"]);
    assert!(disc.entitlements_by_dev_bundle_id()["com.acme.reldemo.dev"]
        .contains_key("aps-environment"));
}

#[test]
fn single_target_watch_app_excluded_from_main_and_included_as_nested_watch_app() {
    let td = TempDir::new().unwrap();
    let repo = td.path();
    fs::create_dir_all(repo.join("WatchSrc")).unwrap();
    fs::create_dir_all(repo.join("AppSrc")).unwrap();
    fs::write(repo.join("WatchSrc/W.swift"), "struct WatchMain {}\n").unwrap();
    fs::write(repo.join("AppSrc/A.swift"), "struct PhoneMain {}\n").unwrap();
    // Deliberately name the single-target watchOS application `AWatch` (alphabetically BEFORE
    // `CompanionApp` in XcodeGen's `BTreeMap`) and omit manual `SDKROOT` (matching real
    // `project.yml` files where XcodeGen emits `WATCHOS_DEPLOYMENT_TARGET` only).
    fs::write(
        repo.join("project.yml"),
        r#"name: Companion
targets:
  AWatch:
    type: application
    platform: watchOS
    deploymentTarget: "10.0"
    sources: [WatchSrc]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.companion.watchkitapp
  CompanionApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [AppSrc]
    dependencies:
      - target: AWatch
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.companion
"#,
    )
    .unwrap();

    let disc = discover_dev_provision_targets(repo, None, ".dev").unwrap();
    assert_eq!(disc.targets.len(), 2, "{:?}", disc.targets);
    assert_eq!(disc.targets[0].kind, "main_app");
    assert_eq!(disc.targets[0].dev_bundle_id, "com.acme.companion.dev");
    assert_eq!(disc.targets[1].kind, "watch_app");
    assert_eq!(
        disc.targets[1].dev_bundle_id,
        "com.acme.companion.dev.watchkitapp"
    );
}

#[test]
fn missing_entitlements_fail_closed_and_unexpandable_nested_id_is_recorded() {
    let td = TempDir::new().unwrap();
    let repo_missing = td.path().join("missing-ent");
    fs::create_dir_all(repo_missing.join("Sources")).unwrap();
    fs::write(repo_missing.join("Sources/App.swift"), "struct A {}\n").unwrap();
    fs::write(
        repo_missing.join("project.yml"),
        r#"name: MissingEnt
targets:
  MissingEnt:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.missing
        CODE_SIGN_ENTITLEMENTS: DoesNotExist.entitlements
"#,
    )
    .unwrap();
    let err = discover_dev_provision_targets(&repo_missing, None, ".dev")
        .unwrap_err()
        .to_string();
    assert!(err.contains("DoesNotExist.entitlements"), "{err}");

    let repo_unexpanded = td.path().join("unexpanded-nested");
    fs::create_dir_all(repo_unexpanded.join("Sources")).unwrap();
    fs::create_dir_all(repo_unexpanded.join("Ext")).unwrap();
    fs::write(repo_unexpanded.join("Sources/App.swift"), "struct A {}\n").unwrap();
    fs::write(repo_unexpanded.join("Ext/E.swift"), "struct E {}\n").unwrap();
    fs::write(
        repo_unexpanded.join("project.yml"),
        r#"name: Unexp
targets:
  Unexp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - target: UnexpWidget
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.unexp
  UnexpWidget:
    type: app-extension
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Ext]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: $(CUSTOM_WIDGET_ID)
"#,
    )
    .unwrap();
    let disc = discover_dev_provision_targets(&repo_unexpanded, None, ".dev").unwrap();
    assert_eq!(disc.dev_bundle_ids(), vec!["com.acme.unexp.dev"]);
    assert_eq!(disc.unresolved_targets.len(), 1);
    assert!(disc.unresolved_targets[0].contains("UnexpWidget"));
    assert!(!disc.warnings.is_empty());
}

#[test]
fn macos_app_bundle_sets_is_macos_and_reads_contents_xcent() {
    let td = TempDir::new().unwrap();
    let app = td.path().join("MacDemo.app");
    let contents = app.join("Contents");
    fs::create_dir_all(&contents).unwrap();
    fs::write(
        contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.acme.macdemo</string>
  <key>CFBundleExecutable</key><string>MacDemo</string>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        contents.join("archived-expanded-entitlements.xcent"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>TEAM123456.group.macdemo</string></array>
</dict></plist>"#,
    )
    .unwrap();
    let disc = discover_dev_provision_targets(&app, None, ".dev").unwrap();
    assert!(disc.is_macos);
    assert_eq!(disc.dev_bundle_ids(), vec!["com.acme.macdemo.dev"]);
    assert!(disc.entitlements_by_dev_bundle_id()["com.acme.macdemo.dev"]
        .contains_key("com.apple.security.application-groups"));
}

#[test]
fn round_trip_parity_with_preview_compat_audit_signed_bundle_ids() {
    use xcloom_pack::ota::compat_audit::{preview_compat_audit, CompatAuditInput};
    use xcloom_pack::ota::EntitlementsPolicy;

    let td = TempDir::new().unwrap();
    let app = td.path().join("Parity.app");
    let ext = app.join("PlugIns/Widget.appex");
    let watch = app.join("Watch/ParityWatch.app");
    let watch_ext = watch.join("PlugIns/WatchWidget.appex");
    let clip = app.join("AppClips/Instant.app");
    for dir in [&app, &ext, &watch, &watch_ext, &clip] {
        fs::create_dir_all(dir).unwrap();
    }
    let write_info = |dir: &Path, bid: &str, exe: &str| {
        fs::write(
            dir.join("Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>{bid}</string>
  <key>CFBundleExecutable</key><string>{exe}</string>
</dict></plist>"#
            ),
        )
        .unwrap();
        fs::write(dir.join(exe), b"stub").unwrap();
    };
    write_info(&app, "com.acme.parity", "Parity");
    write_info(&ext, "com.acme.parity.widget", "Widget");
    write_info(&watch, "com.acme.parity.watchkitapp", "ParityWatch");
    write_info(
        &watch_ext,
        "com.acme.parity.watchkitapp.watchwidget",
        "WatchWidget",
    );
    write_info(&clip, "com.acme.parity.clip", "Instant");

    let disc = discover_dev_provision_targets(&app, None, ".preview").unwrap();
    let audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".preview",
            team_id: "TEAM123456",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();

    let disc_set: BTreeSet<String> = disc.dev_bundle_ids().into_iter().collect();
    let audit_set: BTreeSet<String> = audit
        .bundles
        .iter()
        .map(|b| b.signed_bundle_id.clone())
        .collect();
    assert_eq!(disc_set, audit_set);
    assert_eq!(disc_set.len(), 5);
}
