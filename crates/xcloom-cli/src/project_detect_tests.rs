use super::*;

#[test]
fn native_ios_subdir_only_rebases_plain_native_app_roots() {
    let td = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let ios = root.join("ios");
    fs::create_dir_all(ios.join("App.xcodeproj")).unwrap();
    fs::write(ios.join("App.xcodeproj/project.pbxproj"), "{}").unwrap();
    assert_eq!(native_ios_subdir(&root), Some(ios.clone()));
    assert_eq!(native_ios_subdir(&ios), None, "already inside ios/");

    fs::write(root.join(".xcloom.json"), "{}").unwrap();
    assert_eq!(native_ios_subdir(&root), None, "repo config wins");
    fs::remove_file(root.join(".xcloom.json")).unwrap();

    fs::write(
        root.join("package.json"),
        r#"{"name":"rn","dependencies":{"react-native":"0.80.0"}}"#,
    )
    .unwrap();
    assert_eq!(
        native_ios_subdir(&root),
        None,
        "React Native runs from the root"
    );
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn write_scheme(proj: &Path, name: &str, xml: &str) {
    let dir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(format!("{name}.xcscheme")), xml).unwrap();
}

fn app_scheme_xml(blueprint: &str, buildable: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{blueprint}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <LaunchAction buildConfiguration="Debug">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="{blueprint}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
    </BuildableProductRunnable>
  </LaunchAction>
</Scheme>"#
    )
}

fn ext_scheme_xml(ext_name: &str, host_bp: &str, host_app: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{ext_name}" BuildableName="{ext_name}.appex" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{host_bp}" BuildableName="{host_app}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <LaunchAction buildConfiguration="Debug">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="{host_bp}" BuildableName="{host_app}" ReferencedContainer="container:App.xcodeproj"/>
    </BuildableProductRunnable>
  </LaunchAction>
</Scheme>"#
    )
}

fn fw_scheme_xml(name: &str, buildable: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{name}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
</Scheme>"#
    )
}

#[test]
fn choose_scheme_never_silently_guesses() {
    assert!(!choose_scheme(&s(&["App"]), "X").unwrap().guessed);
    let one_app = choose_scheme(&s(&["App", "AppTests", "AppWidget"]), "X").unwrap();
    assert_eq!(one_app.scheme, "App");
    assert!(!one_app.guessed);
    let by_name = choose_scheme(&s(&["Admin", "Shop", "ShopTests"]), "Shop").unwrap();
    assert_eq!(by_name.scheme, "Shop");
    assert!(by_name.guessed);
    assert!(choose_scheme(&s(&["Admin", "Shop"]), "Other").is_err());
    assert!(choose_scheme(&[], "Other").is_err());
}

#[test]
fn platform_aware_scheme_selection_picks_ios_over_macos_and_tvos() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("NetNewsWire.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    write_scheme(
        &proj,
        "NetNewsWire",
        &app_scheme_xml("NetNewsWire", "NetNewsWire.app"),
    );
    write_scheme(
        &proj,
        "NetNewsWire-iOS",
        &app_scheme_xml("NetNewsWire-iOS", "NetNewsWire.app"),
    );
    write_scheme(
        &proj,
        "NetNewsWire iOS Share Extension",
        &ext_scheme_xml(
            "NetNewsWire iOS Share Extension",
            "NetNewsWire-iOS",
            "NetNewsWire.app",
        ),
    );

    let container = find_container(td.path()).unwrap();
    let cands = discover_shared_scheme_candidates(&container);
    let ios_pick = choose_scheme_for_context(
        &cands,
        container.stem(),
        &["netnewswire"],
        TargetPlatform::Ios,
    )
    .unwrap();
    assert_eq!(ios_pick.scheme, "NetNewsWire-iOS");

    let mac_pick = choose_scheme_for_context(
        &cands,
        container.stem(),
        &["netnewswire"],
        TargetPlatform::MacOs,
    )
    .unwrap();
    assert_eq!(mac_pick.scheme, "NetNewsWire");

    // Swiftfin: Swiftfin (BlueprintName="Swiftfin iOS") beats Swiftfin tvOS on iOS.
    let sf_dir = td.path().join("swiftfin");
    let sf_proj = sf_dir.join("Swiftfin.xcodeproj");
    fs::create_dir_all(&sf_proj).unwrap();
    fs::write(sf_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    write_scheme(
        &sf_proj,
        "Swiftfin",
        &app_scheme_xml("Swiftfin iOS", "Swiftfin.app"),
    );
    write_scheme(
        &sf_proj,
        "Swiftfin tvOS",
        &app_scheme_xml("Swiftfin tvOS", "Swiftfin.app"),
    );
    let sf_container = find_container(&sf_dir).unwrap();
    let sf_cands = discover_shared_scheme_candidates(&sf_container);
    let sf_pick = choose_scheme_for_context(
        &sf_cands,
        sf_container.stem(),
        &["swiftfin"],
        TargetPlatform::Ios,
    )
    .unwrap();
    assert_eq!(sf_pick.scheme, "Swiftfin");
}

#[test]
fn monorepo_root_tooling_package_swift_prefers_nested_app_project() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("firefox-ios-root");
    fs::create_dir_all(&repo).unwrap();
    // Root Danger tooling Package.swift (library only, no executable product)
    fs::write(
            repo.join("Package.swift"),
            r#"// swift-tools-version:5.7
import PackageDescription
let package = Package(
    name: "Danger",
    products: [.library(name: "DangerDepsFirefox", type: .dynamic, targets: ["DangerDependencies"])],
    targets: [.target(name: "DangerDependencies")]
)
"#,
        )
        .unwrap();

    // Sample subproject without shared schemes
    let sample_proj = repo.join("SampleBrowser/SampleBrowser.xcodeproj");
    fs::create_dir_all(&sample_proj).unwrap();
    fs::write(
            sample_proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = SampleBrowser; productType = \"com.apple.product-type.application\"; };",
        )
        .unwrap();

    // Real main app subproject
    let client_proj = repo.join("firefox-ios/Client.xcodeproj");
    fs::create_dir_all(&client_proj).unwrap();
    fs::write(
            client_proj.join("project.pbxproj"),
            "BB = { isa = PBXNativeTarget; name = Client; productType = \"com.apple.product-type.application\"; };",
        )
        .unwrap();
    write_scheme(
        &client_proj,
        "Firefox",
        &app_scheme_xml("Client", "Client.app"),
    );
    write_scheme(
        &client_proj,
        "FirefoxBeta",
        &app_scheme_xml("Client", "Client.app"),
    );
    write_scheme(
        &client_proj,
        "Fennec",
        &app_scheme_xml("Client", "Client.app"),
    );

    // Sibling app subproject
    let focus_proj = repo.join("focus-ios/Blockzilla.xcodeproj");
    fs::create_dir_all(&focus_proj).unwrap();
    fs::write(
            focus_proj.join("project.pbxproj"),
            "CC = { isa = PBXNativeTarget; name = Blockzilla; productType = \"com.apple.product-type.application\"; };",
        )
        .unwrap();
    write_scheme(
        &focus_proj,
        "Focus",
        &app_scheme_xml("Blockzilla", "Focus.app"),
    );

    // Ignored Pods/ directory with an xcodeproj must never be picked.
    let pods_proj = repo.join("Pods/Fake.xcodeproj");
    fs::create_dir_all(&pods_proj).unwrap();
    fs::write(
            pods_proj.join("project.pbxproj"),
            "DD = { isa = PBXNativeTarget; name = Fake; productType = \"com.apple.product-type.application\"; };",
        )
        .unwrap();

    let container =
        find_container(&repo).expect("nested firefox-ios/Client.xcodeproj must be found");
    assert_eq!(container.rel, "firefox-ios/Client.xcodeproj");

    // Standalone real SwiftPM executable repo with only a Sample subproject must keep Package.swift.
    let spm_repo = td.path().join("my-cli");
    fs::create_dir_all(spm_repo.join("SampleApp/SampleApp.xcodeproj")).unwrap();
    fs::write(
        spm_repo.join("Package.swift"),
        "let package = Package(name: \"MyCli\", targets: [.executableTarget(name: \"MyCli\")])\n",
    )
    .unwrap();
    fs::write(
            spm_repo.join("SampleApp/SampleApp.xcodeproj/project.pbxproj"),
            "EE = { isa = PBXNativeTarget; name = SampleApp; productType = \"com.apple.product-type.application\"; };",
        )
        .unwrap();
    assert!(find_container(&spm_repo).is_none());
}

#[test]
fn pbxproj_app_target_fallback_extracts_application_targets_without_xcschemes() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("SampleComponentLibraryApp.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  objects = {
    8A2FE64D = {
      isa = PBXNativeTarget;
      buildPhases = (
        1111 /* Phase 1 */,
        2222 /* Phase 2 */,
      );
      name = SampleComponentLibraryApp;
      productType = "com.apple.product-type.application";
    };
    9B2FE64D = {
      isa = PBXNativeTarget;
      name = SampleComponentLibraryAppTests;
      productType = "com.apple.product-type.bundle.unit-test";
    };
    9C2FE64D = {
      isa = PBXNativeTarget;
      name = ShareExt;
      productType = "com.apple.product-type.app-extension";
    };
  };
}
"#,
    )
    .unwrap();

    let container = find_container(td.path()).unwrap();
    assert!(shared_scheme_names(&container).is_empty());
    let targets = pbxproj_app_target_names(&container);
    assert_eq!(targets, vec!["SampleComponentLibraryApp"]);
}

#[test]
fn smart_scheme_scoring_handles_kickstarter_homeassistant_and_firefox_client() {
    let td = tempfile::tempdir().unwrap();

    // 1. Kickstarter: Kickstarter iOS is the only primary .app scheme (others are frameworks/appex/tools).
    let ks_dir = td.path().join("kickstarter-ios");
    let ks_proj = ks_dir.join("Kickstarter.xcodeproj");
    fs::create_dir_all(&ks_proj).unwrap();
    fs::write(ks_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    write_scheme(
        &ks_proj,
        "Generate GraphQL Library",
        &fw_scheme_xml("Generate GraphQL Library", "Generate GraphQL Library"),
    );
    write_scheme(
        &ks_proj,
        "Kickstarter iOS",
        &app_scheme_xml("Kickstarter-iOS", "Kickstarter.app"),
    );
    write_scheme(
        &ks_proj,
        "Kickstarter-Framework-iOS",
        &fw_scheme_xml(
            "Kickstarter-Framework-iOS",
            "Kickstarter_Framework.framework",
        ),
    );
    write_scheme(
        &ks_proj,
        "Library-iOS",
        &fw_scheme_xml("Library-iOS", "Library.framework"),
    );
    write_scheme(
        &ks_proj,
        "RichPushNotifications",
        &ext_scheme_xml(
            "RichPushNotifications",
            "Kickstarter-iOS",
            "Kickstarter.app",
        ),
    );
    let ks_c = find_container(&ks_dir).unwrap();
    let ks_pick = choose_scheme_for_context(
        &discover_shared_scheme_candidates(&ks_c),
        ks_c.stem(),
        &["kickstarter-ios"],
        TargetPlatform::Ios,
    )
    .unwrap();
    assert_eq!(ks_pick.scheme, "Kickstarter iOS");

    // 2. HomeAssistant: App-Debug beats App-Release, Launcher, WatchApp, and Extensions-*.
    let ha_dir = td.path().join("home-assistant-ios");
    let ha_proj = ha_dir.join("HomeAssistant.xcodeproj");
    fs::create_dir_all(&ha_proj).unwrap();
    fs::write(ha_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    write_scheme(
        &ha_proj,
        "App-Debug",
        &app_scheme_xml("App", "Home Assistant.app"),
    );
    write_scheme(
        &ha_proj,
        "App-Release",
        &app_scheme_xml("App", "Home Assistant.app"),
    );
    write_scheme(
        &ha_proj,
        "Launcher",
        &app_scheme_xml("Launcher", "Home Assistant Launcher.app"),
    );
    write_scheme(
        &ha_proj,
        "WatchApp",
        &app_scheme_xml("WatchApp", "HomeAssistant-WatchApp.app"),
    );
    write_scheme(
        &ha_proj,
        "Extensions-Widgets",
        &ext_scheme_xml("Extensions-Widgets", "App", "Home Assistant.app"),
    );
    write_scheme(&ha_proj, "Codegen", &fw_scheme_xml("Codegen", "Codegen"));
    let ha_c = find_container(&ha_dir).unwrap();
    let ha_pick = choose_scheme_for_context(
        &discover_shared_scheme_candidates(&ha_c),
        ha_c.stem(),
        &["home-assistant-ios"],
        TargetPlatform::Ios,
    )
    .unwrap();
    assert_eq!(ha_pick.scheme, "App-Debug");

    // 3. Firefox Client.xcodeproj: Firefox beats FirefoxBeta, FirefoxStaging, Fennec, Today, Sync.
    let fx_dir = td.path().join("firefox-ios");
    let fx_proj = fx_dir.join("Client.xcodeproj");
    fs::create_dir_all(&fx_proj).unwrap();
    fs::write(fx_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    write_scheme(
        &fx_proj,
        "Account",
        &fw_scheme_xml("Account", "libAccount.a"),
    );
    write_scheme(&fx_proj, "Fennec", &app_scheme_xml("Client", "Client.app"));
    write_scheme(
        &fx_proj,
        "Fennec_Enterprise",
        &app_scheme_xml("Client", "Client.app"),
    );
    write_scheme(&fx_proj, "Firefox", &app_scheme_xml("Client", "Client.app"));
    write_scheme(
        &fx_proj,
        "FirefoxBeta",
        &app_scheme_xml("Client", "Client.app"),
    );
    write_scheme(
        &fx_proj,
        "FirefoxStaging",
        &app_scheme_xml("Client", "Client.app"),
    );
    write_scheme(&fx_proj, "Sync", &fw_scheme_xml("Sync", "Sync.framework"));
    write_scheme(
        &fx_proj,
        "Today",
        &ext_scheme_xml("Today", "Client", "Client.app"),
    );
    let fx_c = find_container(&fx_dir).unwrap();
    let fx_pick = choose_scheme_for_context(
        &discover_shared_scheme_candidates(&fx_c),
        fx_c.stem(),
        &["firefox-ios"],
        TargetPlatform::Ios,
    )
    .unwrap();
    assert_eq!(fx_pick.scheme, "Firefox");
}

#[test]
fn rejects_incomplete_xcworkspace_and_xcodeproj_with_generator_hints() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("element-ios");
    // Partial Riot.xcworkspace (only Package.resolved, NO contents.xcworkspacedata)
    fs::create_dir_all(repo.join("Riot.xcworkspace/xcshareddata/swiftpm")).unwrap();
    fs::write(
        repo.join("Riot.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        "{}\n",
    )
    .unwrap();
    // Partial Riot.xcodeproj (only Riot.xcscheme, NO project.pbxproj)
    fs::create_dir_all(repo.join("Riot.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        repo.join("Riot.xcodeproj/xcshareddata/xcschemes/Riot.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    fs::write(repo.join("project.yml"), "name: Riot\n").unwrap();
    fs::write(repo.join("Podfile"), "platform :ios, '16.0'\n").unwrap();

    let search = find_container_detailed(&repo);
    assert!(
        search.container.is_none(),
        "incomplete workspace/project must NOT be accepted: {:?}",
        search.container
    );
    assert_eq!(search.partial_hints.len(), 2);
    assert!(
        search
            .partial_hints
            .iter()
            .any(|h| h.rel == "Riot.xcworkspace" && h.message.contains("pod install")),
        "expected pod install hint for partial workspace: {:?}",
        search.partial_hints
    );
    assert!(
        search
            .partial_hints
            .iter()
            .any(|h| h.rel == "Riot.xcodeproj" && h.message.contains("xcodegen generate")),
        "expected xcodegen generate hint for partial project: {:?}",
        search.partial_hints
    );
}

#[cfg(unix)]
#[test]
fn xcodebuild_list_schemes_times_out_and_kills_stalled_process() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Stall.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    let fake_bin = td.path().join("stalled-xcodebuild");
    // The stand-in writes `done` only once its 30 s are up: a timeout that waited for it instead
    // of killing it leaves the file behind.
    let done = td.path().join("stalled-xcodebuild.done");
    xcloom_test_support::write_cached_stub_script(
        &fake_bin,
        &format!("#!/bin/sh\n/bin/sleep 30\n: > '{}'\n", done.display()),
    );

    let container = Container {
        kind: ContainerKind::Project,
        rel: "Stall.xcodeproj".to_string(),
        path: proj,
    };
    let cwd = td.path().to_path_buf();
    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "xcodebuild -list past its 50 ms timeout",
        move || {
            xcodebuild_list_schemes_with(
                fake_bin.to_str().unwrap(),
                &cwd,
                &container,
                Duration::from_millis(50),
            )
            .unwrap_err()
        },
    );
    assert!(
        err.contains("timed out"),
        "expected explicit timeout error, got: {err}"
    );
    assert!(
        !done.exists(),
        "the stalled xcodebuild ran to its end instead of being killed"
    );
}

#[cfg(unix)]
#[test]
fn run_command_with_timeout_sigkills_grandchild_holding_stdout_open() {
    let td = tempfile::tempdir().unwrap();
    let pid_file = td.path().join("grandchild.pid");
    let done = td.path().join("grandchild.done");
    let fake_bin = td.path().join("spawns-grandchild");
    // Fork a background grandchild that sleeps 30 s with the inherited stdout/stderr, then writes
    // `done`. Without process-group SIGKILL, killing only the shell leaves the grandchild alive
    // holding stdout open, and `stdout_thread.join()` waits until it ends: the call would then
    // return only after `done` exists.
    xcloom_test_support::write_cached_stub_script(
        &fake_bin,
        &format!(
            "#!/bin/sh\n/bin/sh -c 'sleep 30; : > \"$1\"' g '{}' &\necho \"$!\" > '{}'\nwait\n",
            done.display(),
            pid_file.display()
        ),
    );

    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "run_command_with_timeout with a grandchild holding stdout",
        move || {
            let mut cmd = Command::new(&fake_bin);
            run_command_with_timeout(&mut cmd, Duration::from_millis(70), "grandchild-test")
                .unwrap_err()
        },
    );
    assert!(err.contains("timed out"), "unexpected error: {err}");
    assert!(
        !done.exists(),
        "timeout cleanup waited for the grandchild holding stdout to end"
    );

    if let Ok(raw_pid) = fs::read_to_string(&pid_file)
        && let Ok(gpid) = raw_pid.trim().parse::<libc::pid_t>()
    {
        // Wait for the kernel to reap the SIGKILLed grandchild without wall-clock sleep. Generous
        // for a loaded host, yet far below the grandchild's own 30 s.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut alive = true;
        while Instant::now() < deadline {
            let rc = unsafe { libc::kill(gpid, 0) };
            if rc != 0 {
                alive = false;
                break;
            }
            thread::yield_now();
        }
        assert!(
            !alive,
            "grandchild pid {gpid} must be SIGKILLed with the process group"
        );
    }
}

#[cfg(unix)]
#[test]
fn discover_shared_scheme_candidates_uses_bounded_confined_reader() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use xcloom_direct::xcscheme::MAX_SCHEME_FILE_BYTES;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(outside.join("xcshareddata/xcschemes")).unwrap();

    // Workspace + member project inside repo.
    let ws = repo.join("Demo.xcworkspace");
    let member = repo.join("Member.xcodeproj");
    let escaped_proj = repo.join("Escaped.xcodeproj");
    fs::create_dir_all(ws.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(member.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(&escaped_proj).unwrap();
    fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Member.xcodeproj"></FileRef>
   <FileRef location = "group:Escaped.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    fs::write(member.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(escaped_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

    // 1. Valid in-root workspace member scheme parses normally.
    write_scheme(
        &member,
        "ValidApp",
        &app_scheme_xml("ValidApp", "ValidApp.app"),
    );

    let sdir = ws.join("xcshareddata/xcschemes");

    // 2. Symlinked `.xcscheme` pointing to an IN-ROOT regular file must NOT be followed or parsed
    //    (proving leaf-symlink rejection independently of out-of-root confinement).
    let target_xml = repo.join("in_root_target.xcscheme");
    fs::write(&target_xml, app_scheme_xml("LeakedApp", "LeakedApp.app")).unwrap();
    symlink(&target_xml, sdir.join("Symlinked.xcscheme")).unwrap();

    // 3. Oversized (> MAX_SCHEME_FILE_BYTES) `.xcscheme` must NOT be read/parsed.
    let oversized = format!(
        "{}{}",
        app_scheme_xml("HugeApp", "HugeApp.app"),
        " ".repeat((MAX_SCHEME_FILE_BYTES as usize) + 1)
    );
    fs::write(sdir.join("Oversized.xcscheme"), oversized).unwrap();

    // 4. Non-UTF-8 `.xcscheme` must be handled cleanly without panicking.
    fs::write(sdir.join("NonUtf8.xcscheme"), [0xff, 0xfe, 0x00]).unwrap();

    // 5. FIFO `.xcscheme` must NOT block discovery.
    let fifo = sdir.join("Fifo.xcscheme");
    let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

    // 6. Regular file outside repo reached via symlinked `xcshareddata/` directory.
    fs::write(
        outside.join("xcshareddata/xcschemes/Escaped.xcscheme"),
        app_scheme_xml("EscapedApp", "EscapedApp.app"),
    )
    .unwrap();
    symlink(
        outside.join("xcshareddata"),
        escaped_proj.join("xcshareddata"),
    )
    .unwrap();

    let container = find_container(&repo).expect("workspace container must be detected");
    let (tx, rx) = std::sync::mpsc::channel();
    let cont_clone = container.clone();
    std::thread::spawn(move || {
        let _ = tx.send(discover_shared_scheme_candidates(&cont_clone));
    });
    let cands = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("discover_shared_scheme_candidates blocked on a FIFO .xcscheme");

    let by_name = |name: &str| {
        cands
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing candidate {name} in {cands:?}"))
    };

    let valid = by_name("ValidApp");
    assert!(valid.has_xml);
    assert!(valid.is_primary_app);
    assert_eq!(valid.primary_blueprint.as_deref(), Some("ValidApp"));
    assert_eq!(
        valid.primary_buildable_name.as_deref(),
        Some("ValidApp.app")
    );

    for refused in ["Symlinked", "Oversized", "NonUtf8", "Fifo", "Escaped"] {
        let cand = by_name(refused);
        assert_eq!(
            cand,
            &SchemeCandidate::from_name(refused),
            "{refused} must fall back to name-only SchemeCandidate without parsing XML"
        );
    }
}

#[test]
fn json_project_is_discoverable_without_a_legacy_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("Tiny.xcodeproj");
    fs::create_dir(&proj).unwrap();
    assert!(!has_local_project(dir.path(), None));
    fs::write(proj.join("project.xcproj"), "{}").unwrap();
    assert!(has_local_project(dir.path(), None));
    assert!(find_container_detailed(dir.path()).partial_hints.is_empty());
}
