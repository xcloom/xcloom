use super::*;
use crate::dep_snapshot::{read_snapshot_stamp, DepSnapshotKey, DepSnapshotStore};
use crate::detect::detect_project;
use crate::env_resolver::{resolve_build_env, EnvResolverConfig};
use std::collections::BTreeMap;
use tempfile::TempDir;

fn write_file(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

#[cfg(unix)]
fn make_executable_script(path: &Path, body: &str) {
    xcloom_test_support::write_cached_stub_script(path, body);
}

#[test]
fn plans_js_and_cocoapods_steps_in_order_for_react_native() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    write_file(dir.path(), "ios/Podfile", "platform :ios, '16.0'\n");
    write_file(dir.path(), "ios/Podfile.lock", "PODS:\n");

    let det = detect_project(dir.path()).unwrap();
    let plan = plan_prepare(&det, &PrepareConfig::default());

    assert_eq!(plan.steps.len(), 2);
    assert_eq!(plan.steps[0].program, "pnpm");
    assert_eq!(plan.steps[0].args, vec!["install", "--frozen-lockfile"]);
    assert_eq!(plan.steps[1].program, "pod");
    assert_eq!(plan.steps[1].args, vec!["install", "--deployment"]);
    assert!(!plan.steps[1].unlocked_install);
    assert!(plan.warnings.is_empty());
}

#[test]
fn plans_expo_prebuild_and_flags_unlocked_cocoapods() {
    let expo_dir = TempDir::new().unwrap();
    write_file(
        expo_dir.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"expo":"~52.0.0"}}"#,
    );
    write_file(expo_dir.path(), "package-lock.json", "{}");
    let det_expo = detect_project(expo_dir.path()).unwrap();
    let plan_expo = plan_prepare(&det_expo, &PrepareConfig::default());
    assert!(
        plan_expo.redetect_after_prebuild,
        "Expo missing ios/ must flag post-prebuild re-detection"
    );
    assert_eq!(plan_expo.steps.len(), 3);
    assert_eq!(plan_expo.steps[0].program, "npm");
    assert_eq!(plan_expo.steps[0].args, vec!["ci"]);
    assert_eq!(plan_expo.steps[1].program, "npx");
    assert_eq!(
        plan_expo.steps[1].args,
        vec!["expo", "prebuild", "--platform", "ios", "--no-install"]
    );
    assert_eq!(plan_expo.steps[2].program, "pod");
    assert_eq!(plan_expo.steps[2].args, vec!["install"]);
    assert!(plan_expo.steps[2].working_dir.ends_with("ios"));
    assert!(plan_expo.steps[2].unlocked_install);
    assert!(
        plan_expo
            .warnings
            .iter()
            .any(|w| w.contains("post-prebuild re-detection")),
        "expected post-prebuild re-detection warning, got {:?}",
        plan_expo.warnings
    );

    // Unlocked CocoaPods plan when Podfile.lock is absent.
    let pod_dir = TempDir::new().unwrap();
    write_file(pod_dir.path(), "Podfile", "platform :ios, '16.0'\n");
    let det_pod = detect_project(pod_dir.path()).unwrap();
    let plan_pod = plan_prepare(&det_pod, &PrepareConfig::default());
    assert!(!plan_pod.redetect_after_prebuild);
    assert_eq!(plan_pod.steps.len(), 1);
    assert_eq!(plan_pod.steps[0].program, "pod");
    assert_eq!(plan_pod.steps[0].args, vec!["install"]);
    assert!(plan_pod.steps[0].unlocked_install);
    assert!(!plan_pod.warnings.is_empty());
}

#[test]
fn plans_flutter_pub_get_and_parameterized_kmp_task() {
    let flutter_dir = TempDir::new().unwrap();
    write_file(
        flutter_dir.path(),
        "pubspec.yaml",
        "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n",
    );
    let det_fl = detect_project(flutter_dir.path()).unwrap();
    let plan_fl = plan_prepare(&det_fl, &PrepareConfig::default());
    assert_eq!(plan_fl.steps.len(), 1);
    assert_eq!(plan_fl.steps[0].program, "flutter");
    assert_eq!(plan_fl.steps[0].args, vec!["pub", "get"]);

    let kmp_dir = TempDir::new().unwrap();
    write_file(kmp_dir.path(), "gradlew", "#!/bin/sh\n");
    write_file(
        kmp_dir.path(),
        "shared/build.gradle.kts",
        "plugins { kotlin(\"multiplatform\") }\n",
    );
    let det_kmp = detect_project(kmp_dir.path()).unwrap();
    let plan_kmp = plan_prepare(
        &det_kmp,
        &PrepareConfig::with_kmp_task(":shared:assembleXCFramework"),
    );
    assert_eq!(plan_kmp.steps.len(), 1);
    assert_eq!(plan_kmp.steps[0].program, "./gradlew");
    assert_eq!(plan_kmp.steps[0].args, vec![":shared:assembleXCFramework"]);
}

#[test]
fn execute_prepare_fails_immediately_on_missing_toolchain() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(dir.path(), "package-lock.json", "{}");
    let det = detect_project(dir.path()).unwrap();
    let plan = plan_prepare(&det, &PrepareConfig::default());

    let home = TempDir::new().unwrap();
    let env = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
    );
    let err = execute_prepare(
        &plan,
        &env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap_err();
    assert!(matches!(err, PrepareError::MissingToolchain { .. }));
}

#[cfg(unix)]
#[test]
fn execute_prepare_removes_preexisting_snapshot_stamp_before_pkg_manager_runs() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let src_pods = tmp.path().join("src/Pods");
    write_file(&src_pods, "Manifest.lock", "PODS:\n  - A (1.0)\n");
    write_file(&src_pods, "A/A.h", "int a;\n");

    let repo = tmp.path().join("repo");
    write_file(&repo, "Podfile", "platform :ios, '16.0'\n");
    write_file(&repo, "Podfile.lock", "PODS:\n  - A (1.0)\n");

    let podfile_lock = repo.join("Podfile.lock");
    let key = DepSnapshotKey::for_pods(&podfile_lock, "ios-18").unwrap();
    store
        .capture_snapshot(&key, &podfile_lock, &src_pods)
        .unwrap();
    store
        .restore_snapshot(&key, &repo, &repo.join("Pods"))
        .unwrap()
        .unwrap();
    assert!(read_snapshot_stamp(store.root(), &repo.join("Pods"), &podfile_lock).is_some());

    // Plant a legacy worktree stamp file and make Manifest.lock stale so
    // plan_prepare schedules `pod install --deployment` and clears the legacy stamp.
    write_file(&repo, "Pods/.xcloom-dep-snapshot.json", "{}");
    write_file(&repo, "Pods/Manifest.lock", "PODS:\n  - A (0.9)\n");
    let det = detect_project(&repo).unwrap();
    let plan = plan_prepare(&det, &PrepareConfig::default());
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.steps[0].program, "pod");

    // Install a real POSIX shell executable at `bin/pod` that verifies the stamp is ALREADY gone.
    let tool_bin = tmp.path().join("bin");
    let pod_script = tool_bin.join("pod");
    make_executable_script(
        &pod_script,
        "#!/bin/sh\nif [ -e \"Pods/.xcloom-dep-snapshot.json\" ]; then\n  echo 'stale stamp still exists' >&2\n  exit 42\nfi\necho 'pod ok'\nexit 0\n",
    );

    let mut host_env = BTreeMap::new();
    host_env.insert(
        "POD_BINARY".to_string(),
        pod_script.to_string_lossy().into_owned(),
    );
    let cfg = EnvResolverConfig::hermetic(tmp.path().join("home"), host_env);
    let env = resolve_build_env(&det, &cfg);

    let outcome = execute_prepare(
        &plan,
        &env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap();
    assert_eq!(outcome.steps.len(), 1);
    assert_eq!(outcome.steps[0].exit_code, 0);
    assert!(outcome.steps[0].stdout_tail.contains("pod ok"));
    assert!(!repo.join("Pods/.xcloom-dep-snapshot.json").exists());
}

#[cfg(unix)]
#[test]
fn execute_prepare_reports_structured_step_failure() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    write_file(&repo, "Podfile", "platform :ios, '16.0'\n");
    write_file(&repo, "Podfile.lock", "PODS:\n");
    let det = detect_project(&repo).unwrap();
    let plan = plan_prepare(&det, &PrepareConfig::default());

    let pod_script = tmp.path().join("bin/pod");
    make_executable_script(
        &pod_script,
        "#!/bin/sh\necho 'fatal pod error' >&2\nexit 17\n",
    );

    let mut host_env = BTreeMap::new();
    host_env.insert(
        "POD_BINARY".to_string(),
        pod_script.to_string_lossy().into_owned(),
    );
    let cfg = EnvResolverConfig::hermetic(tmp.path().join("home"), host_env);
    let env = resolve_build_env(&det, &cfg);

    let err = execute_prepare(
        &plan,
        &env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap_err();
    match err {
        PrepareError::StepFailed(detail) => {
            assert_eq!(detail.exit_code, Some(17));
            assert!(detail.stderr_tail.contains("fatal pod error"));
        }
        other => panic!("expected StepFailed, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn p0_04_1_untrusted_prepare_forbids_podfile_expo_and_gradlew() {
    // Default trust policy must be restrictive / untrusted.
    let default_policy = PrepareTrustPolicy::default();
    assert!(default_policy.is_untrusted());
    assert!(default_policy.should_isolate_home());
    assert!(PrepareTrustPolicy::from_flags(true, true).is_untrusted());

    let tmp = TempDir::new().unwrap();
    let marker = tmp.path().join("pwned.txt");

    // 1. CocoaPods (Podfile Ruby execution) must be refused without executing `pod`.
    {
        let repo = tmp.path().join("pods-repo");
        write_file(&repo, "Podfile", "system('touch pwned')\n");
        write_file(&repo, "Podfile.lock", "PODS:\n");
        let det = detect_project(&repo).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());
        let pod_bin = tmp.path().join("bin/pod");
        make_executable_script(
            &pod_bin,
            &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        );
        let mut host_env = BTreeMap::new();
        host_env.insert(
            "POD_BINARY".to_string(),
            pod_bin.to_string_lossy().into_owned(),
        );
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(tmp.path().join("h1"), host_env),
        );
        let err = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, PrepareError::UntrustedRepoHooksForbidden { .. }),
            "expected UntrustedRepoHooksForbidden for Podfile, got {err:?}"
        );
        assert!(!marker.exists(), "pod binary must never have been spawned");
    }

    // 2. Expo prebuild (app.config.js execution) must be refused without running JS or npx.
    {
        let repo = tmp.path().join("expo-repo");
        write_file(
            &repo,
            "package.json",
            r#"{"name":"expo-pr","dependencies":{"expo":"~52.0.0"}}"#,
        );
        write_file(&repo, "package-lock.json", "{}");
        let det = detect_project(&repo).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());
        assert!(plan
            .steps
            .iter()
            .any(|s| matches!(s.kind, PrepareStepKind::ExpoPrebuild)));
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(tmp.path().join("h2"), BTreeMap::new()),
        );
        let err = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::untrusted(),
        )
        .unwrap_err();
        assert!(
            matches!(err, PrepareError::UntrustedRepoHooksForbidden { .. }),
            "expected UntrustedRepoHooksForbidden for ExpoPrebuild, got {err:?}"
        );
    }

    // 3. Repo `./gradlew` must be refused without running the wrapper script.
    {
        let repo = tmp.path().join("kmp-repo");
        let gradlew = repo.join("gradlew");
        make_executable_script(
            &gradlew,
            &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        );
        write_file(
            &repo,
            "shared/build.gradle.kts",
            "plugins { kotlin(\"multiplatform\") }\n",
        );
        let det = detect_project(&repo).unwrap();
        let plan = plan_prepare(&det, &PrepareConfig::default());
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(tmp.path().join("h3"), BTreeMap::new()),
        );
        let err = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::from_flags(false, false),
        )
        .unwrap_err();
        assert!(
            matches!(err, PrepareError::UntrustedRepoHooksForbidden { .. }),
            "expected UntrustedRepoHooksForbidden for ./gradlew, got {err:?}"
        );
        assert!(!marker.exists(), "./gradlew must never have been executed");
    }
}

#[cfg(unix)]
#[test]
fn p0_04_1_untrusted_js_install_enforces_ignore_scripts_and_isolates_home() {
    let tmp = TempDir::new().unwrap();
    let real_home = tmp.path().join("real-user-home");
    write_file(
        &real_home,
        ".npmrc",
        "//registry.npmjs.org/:_authToken=SECRET_TOKEN\n",
    );
    write_file(
        &real_home,
        ".netrc",
        "machine github.com password TOP_SECRET\n",
    );
    write_file(
        &real_home,
        ".gradle/gradle.properties",
        "signingPassword=SECRET\n",
    );
    write_file(
        &real_home,
        "AuthKey_ASC123.p8",
        "-----BEGIN PRIVATE KEY-----\n",
    );

    let repo = tmp.path().join("rn-js-only");
    write_file(
        &repo,
        "package.json",
        r#"{"name":"rn-pr","dependencies":{"react-native":"0.79.0"}}"#,
    );
    write_file(&repo, "package-lock.json", "{}");
    let det = detect_project(&repo).unwrap();
    let plan = plan_prepare(&det, &PrepareConfig::default());
    assert_eq!(plan.steps.len(), 1);
    assert!(matches!(
        plan.steps[0].kind,
        PrepareStepKind::JsInstall { .. }
    ));

    // Real executable scripts for `node` and `npm` in a clean bin dir.
    let tool_bin = tmp.path().join("bin");
    let node_bin = tool_bin.join("node");
    make_executable_script(&node_bin, "#!/bin/sh\nexit 0\n");
    let npm_bin = tool_bin.join("npm");
    make_executable_script(
        &npm_bin,
        "#!/bin/sh\nprintf 'ARGS=%s\\nHOME=%s\\nIGNORE_ENV=%s\\nHAS_NPMRC=%s\\nHAS_NETRC=%s\\nHAS_P8=%s\\n' \"$*\" \"$HOME\" \"$NPM_CONFIG_IGNORE_SCRIPTS\" \"$(test -e \"$HOME/.npmrc\" && echo yes || echo no)\" \"$(test -e \"$HOME/.netrc\" && echo yes || echo no)\" \"$(test -e \"$HOME/AuthKey_ASC123.p8\" && echo yes || echo no)\"\nexit 0\n",
    );

    let mut host_env = BTreeMap::new();
    host_env.insert(
        "NODE_BINARY".to_string(),
        node_bin.to_string_lossy().into_owned(),
    );
    let env = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(real_home.clone(), host_env),
    );
    assert_eq!(
        env.vars.get("HOME").map(String::as_str),
        Some(real_home.to_string_lossy().as_ref())
    );

    let outcome = execute_prepare(
        &plan,
        &env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::untrusted(),
    )
    .unwrap();
    assert_eq!(outcome.steps.len(), 1);
    assert!(
        outcome.steps[0]
            .args
            .iter()
            .any(|a| a == "--ignore-scripts"),
        "effective args must enforce --ignore-scripts: {:?}",
        outcome.steps[0].args
    );

    let out = &outcome.steps[0].stdout_tail;
    assert!(out.contains("ARGS=ci --ignore-scripts"), "stdout: {out}");
    assert!(out.contains("IGNORE_ENV=true"), "stdout: {out}");
    assert!(
        out.contains("HAS_NPMRC=no"),
        "child must not see ~/.npmrc: {out}"
    );
    assert!(
        out.contains("HAS_NETRC=no"),
        "child must not see ~/.netrc: {out}"
    );
    assert!(
        out.contains("HAS_P8=no"),
        "child must not see ASC .p8 key: {out}"
    );
    assert!(
        !out.contains(real_home.to_string_lossy().as_ref()),
        "child HOME must be an isolated temp dir, not real HOME: {out}"
    );
}

#[cfg(unix)]
#[test]
fn p0_04_1_execute_prepare_enforces_bounded_timeout_and_kills_child() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("hang-repo");
    fs::create_dir_all(&repo).unwrap();

    // Create a POSIX FIFO and keep the write-end open in the test so the child blocks
    // cleanly on `read` with zero CPU spin and zero `sleep`.
    let fifo = tmp.path().join("block.fifo");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    let _keep_fifo_open = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();

    let blocker = tmp.path().join("bin/blocker");
    make_executable_script(
        &blocker,
        &format!("#!/bin/sh\nread _unused < '{}'\nexit 0\n", fifo.display()),
    );

    let plan = PreparePlan {
        framework: FrameworkKind::NativeXcode,
        steps: vec![PrepareStep {
            kind: PrepareStepKind::Custom,
            name: "bounded-hang".to_string(),
            program: blocker.to_string_lossy().into_owned(),
            args: Vec::new(),
            working_dir: repo,
            reason: "Verify bounded execution timeout".to_string(),
            target_dep_dir: None,
            unlocked_install: false,
        }],
        warnings: Vec::new(),
        redetect_after_prebuild: false,
        snapshot_env_tag: None,
    };
    let env = EnvResolution {
        vars: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
        path_entries: vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")],
        missing_tools: Vec::new(),
        tool_versions: BTreeMap::new(),
        version_mismatches: Vec::new(),
        warnings: Vec::new(),
    };
    let exec_cfg = PrepareExecConfig {
        max_output_tail_bytes: 1024,
        step_timeout: Duration::from_millis(40),
    };

    // The blocker never exits on its own while the FIFO stays open: a timeout that does not
    // kill it would hang here, so the guard turns that hang into a failure.
    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "execute_prepare with a 40 ms step timeout",
        move || {
            execute_prepare(&plan, &env, &exec_cfg, &PrepareTrustPolicy::trusted()).unwrap_err()
        },
    );

    match err {
        PrepareError::StepTimedOut(detail) => {
            assert_eq!(detail.step_name, "bounded-hang");
            assert_eq!(detail.timeout_ms, 40);
        }
        other => panic!("expected StepTimedOut, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn p0b_timeout_does_not_hang_when_setsid_grandchild_holds_pipes_open() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("detached-hang-repo");
    fs::create_dir_all(&repo).unwrap();

    let fifo = tmp.path().join("grandchild.fifo");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    let keep_fifo_open = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();

    let pidfile = tmp.path().join("grandchild.pid");
    // The grandchild is meant to outlive `execute_prepare`: kill it when the test ends.
    let _cleanup = xcloom_test_support::KillPidFileOnDrop::always(pidfile.clone());

    // Run `/bin/sh -c` directly (avoids macOS syspolicyd scan delay on newly created
    // script files) to fork a `setsid()` detached grandchild holding stdout/stderr open
    // while blocked on the FIFO (zero sleep, portable across macOS and Linux).
    let inline_script = concat!(
        "if command -v perl >/dev/null 2>&1; then\n",
        "exec perl -MPOSIX -e '\n",
        "my ($fifo, $pidfile) = @ARGV;\n",
        "my $pid = fork();\n",
        "if ($pid == 0) {\n",
        "    POSIX::setsid() or POSIX::_exit(2);\n",
        "    open my $pf, \">\", \"$pidfile.tmp\" or POSIX::_exit(3);\n",
        "    print $pf $$;\n",
        "    close $pf;\n",
        "    rename \"$pidfile.tmp\", $pidfile;\n",
        "    select((select(STDOUT), $| = 1)[0]);\n",
        "    print STDOUT \"grandchild-holding-pipe\\n\";\n",
        "    open my $ff, \"<\", $fifo or POSIX::_exit(4);\n",
        "    my $buf; sysread($ff, $buf, 1);\n",
        "    POSIX::_exit(0);\n",
        "}\n",
        "open my $ff, \"<\", $fifo or POSIX::_exit(5);\n",
        "my $buf; sysread($ff, $buf, 1);\n",
        "' \"$1\" \"$2\"\n",
        "else\n",
        "exec python3 -c '\n",
        "import os, sys\n",
        "fifo, pidfile = sys.argv[1], sys.argv[2]\n",
        "pid = os.fork()\n",
        "if pid == 0:\n",
        "    os.setsid()\n",
        "    with open(pidfile + \".tmp\", \"w\") as f:\n",
        "        f.write(str(os.getpid()))\n",
        "    os.replace(pidfile + \".tmp\", pidfile)\n",
        "    sys.stdout.write(\"grandchild-holding-pipe\\n\")\n",
        "    sys.stdout.flush()\n",
        "    fd = os.open(fifo, os.O_RDONLY)\n",
        "    os.read(fd, 1)\n",
        "    os._exit(0)\n",
        "fd = os.open(fifo, os.O_RDONLY)\n",
        "os.read(fd, 1)\n",
        "' \"$1\" \"$2\"\n",
        "fi\n"
    );

    let plan = PreparePlan {
        framework: FrameworkKind::NativeXcode,
        steps: vec![PrepareStep {
            kind: PrepareStepKind::Custom,
            name: "detached-grandchild-hang".to_string(),
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                inline_script.to_string(),
                "spawn-detached".to_string(),
                fifo.to_string_lossy().into_owned(),
                pidfile.to_string_lossy().into_owned(),
            ],
            working_dir: repo,
            reason: "Verify timeout returns promptly even if setsid grandchild keeps stdout open"
                .to_string(),
            target_dep_dir: None,
            unlocked_install: false,
        }],
        warnings: Vec::new(),
        redetect_after_prebuild: false,
        snapshot_env_tag: None,
    };
    let env = EnvResolution {
        vars: BTreeMap::from([(
            "PATH".to_string(),
            "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin".to_string(),
        )]),
        path_entries: vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")],
        missing_tools: Vec::new(),
        tool_versions: BTreeMap::new(),
        version_mismatches: Vec::new(),
        warnings: Vec::new(),
    };
    let exec_cfg = PrepareExecConfig {
        max_output_tail_bytes: 1024,
        step_timeout: Duration::from_millis(500),
    };

    // The grandchild keeps stdout open until the test closes the FIFO, after this call: a
    // timeout that waits for pipe EOF would hang here, so the guard turns that into a failure.
    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "execute_prepare while a setsid grandchild holds its pipes",
        move || {
            execute_prepare(&plan, &env, &exec_cfg, &PrepareTrustPolicy::trusted()).unwrap_err()
        },
    );

    match err {
        PrepareError::StepTimedOut(detail) => {
            assert_eq!(detail.step_name, "detached-grandchild-hang");
            assert_eq!(detail.timeout_ms, 500);
            assert!(
                detail.stdout_tail.contains("grandchild-holding-pipe"),
                "expected partial stdout from detached grandchild, got stdout={:?} stderr={:?}",
                detail.stdout_tail,
                detail.stderr_tail
            );
        }
        other => panic!("expected StepTimedOut, got {other:?}"),
    }

    // Confirm the detached grandchild genuinely escaped the child process group
    // and was still alive when execute_prepare returned; Drop guard kills it cleanly.
    let grandchild_pid: libc::pid_t = fs::read_to_string(&pidfile)
        .expect("grandchild should have written pidfile")
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        unsafe { libc::kill(grandchild_pid, 0) },
        0,
        "detached setsid grandchild should still be alive before Drop cleanup"
    );
    drop(keep_fifo_open);
}

#[test]
fn p1_04_6_plan_prepare_reinstalls_when_node_modules_exists_but_stale_for_npm_pnpm_yarn_and_store()
{
    // 1. npm: matching `.package-lock.json` -> skipped; drifted `package-lock.json` -> reinstall planned.
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        let lock_v1 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"1.0.0","integrity":"sha512-v1"}}}"#;
        write_file(dir.path(), "package-lock.json", lock_v1);
        write_file(dir.path(), "node_modules/.package-lock.json", lock_v1);
        write_file(
            dir.path(),
            "node_modules/foo/index.js",
            "module.exports = 1;\n",
        );

        let det_fresh = detect_project(dir.path()).unwrap();
        let plan_fresh = plan_prepare(&det_fresh, &PrepareConfig::default());
        assert!(
            plan_fresh.steps.is_empty(),
            "fresh npm node_modules must not schedule reinstall: {:?}",
            plan_fresh.steps
        );

        // Bump lockfile without updating node_modules/.package-lock.json.
        let lock_v2 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"2.0.0","integrity":"sha512-v2"}}}"#;
        write_file(dir.path(), "package-lock.json", lock_v2);
        let det_stale = detect_project(dir.path()).unwrap();
        assert!(
            det_stale
                .missing_prerequisites
                .iter()
                .any(|p| p.code == "stale_node_modules"),
            "detect_project must report stale_node_modules"
        );
        let plan_stale = plan_prepare(&det_stale, &PrepareConfig::default());
        assert_eq!(plan_stale.steps.len(), 1);
        assert_eq!(plan_stale.steps[0].program, "npm");
        assert_eq!(plan_stale.steps[0].args, vec!["ci"]);
    }

    // 2. pnpm: `.pnpm/lock.yaml` mismatch AND `.modules.yaml` missing new package -> reinstall planned.
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        let lock_v1 = "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {}\n";
        write_file(dir.path(), "pnpm-lock.yaml", lock_v1);
        write_file(dir.path(), "node_modules/.pnpm/lock.yaml", lock_v1);
        write_file(
            dir.path(),
            "node_modules/.modules.yaml",
            "hoistedDependencies:\n  /foo@1.0.0:\n    foo: public\n",
        );

        let det_fresh = detect_project(dir.path()).unwrap();
        assert!(plan_prepare(&det_fresh, &PrepareConfig::default())
            .steps
            .is_empty());

        let lock_v2 = "lockfileVersion: '9.0'\npackages:\n  foo@2.0.0:\n    resolution: {}\n";
        write_file(dir.path(), "pnpm-lock.yaml", lock_v2);
        let det_stale = detect_project(dir.path()).unwrap();
        let plan_stale = plan_prepare(&det_stale, &PrepareConfig::default());
        assert_eq!(plan_stale.steps.len(), 1);
        assert_eq!(plan_stale.steps[0].program, "pnpm");
        assert_eq!(
            plan_stale.steps[0].args,
            vec!["install", "--frozen-lockfile"]
        );

        // Remove `.pnpm/lock.yaml` so `.modules.yaml` check handles it directly.
        fs::remove_file(dir.path().join("node_modules/.pnpm/lock.yaml")).unwrap();
        let det_mod_stale = detect_project(dir.path()).unwrap();
        let plan_mod_stale = plan_prepare(&det_mod_stale, &PrepareConfig::default());
        assert_eq!(plan_mod_stale.steps.len(), 1);
        assert_eq!(plan_mod_stale.steps[0].program, "pnpm");
    }

    // 3. yarn: `.yarn-state.yml` missing new resolution from `yarn.lock` -> reinstall planned.
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        let lock_v1 =
            "__metadata:\n  version: 8\n\"foo@npm:^1.0.0\":\n  resolution: \"foo@npm:1.0.0\"\n";
        write_file(dir.path(), "yarn.lock", lock_v1);
        write_file(
            dir.path(),
            "node_modules/.yarn-state.yml",
            "\"foo@npm:1.0.0\":\n  locations:\n    - \"node_modules/foo\"\n",
        );
        let det_fresh = detect_project(dir.path()).unwrap();
        assert!(plan_prepare(&det_fresh, &PrepareConfig::default())
            .steps
            .is_empty());

        let lock_v2 =
            "__metadata:\n  version: 8\n\"foo@npm:^2.0.0\":\n  resolution: \"foo@npm:2.0.0\"\n";
        write_file(dir.path(), "yarn.lock", lock_v2);
        let det_stale = detect_project(dir.path()).unwrap();
        let plan_stale = plan_prepare(&det_stale, &PrepareConfig::default());
        assert_eq!(plan_stale.steps.len(), 1);
        assert_eq!(plan_stale.steps[0].program, "yarn");
        assert_eq!(
            plan_stale.steps[0].args,
            vec!["install", "--frozen-lockfile"]
        );
    }

    // 4. Store-side restore record invalidation triggers reinstall even when `.package-lock.json` is unchanged.
    {
        let tmp = TempDir::new().unwrap();
        let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();
        let lock_body = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"1.0.0","integrity":"sha512-v1"}}}"#;

        let src_nm = tmp.path().join("src/node_modules");
        write_file(&src_nm, ".package-lock.json", lock_body);
        write_file(&src_nm, "foo/index.js", "module.exports = 1;\n");
        let src_lock = tmp.path().join("src/package-lock.json");
        fs::write(&src_lock, lock_body).unwrap();
        let key = DepSnapshotKey::for_node_modules(&src_lock, "node-22").unwrap();
        store.capture_snapshot(&key, &src_lock, &src_nm).unwrap();

        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        write_file(
            &repo,
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(&repo, "package-lock.json", lock_body);
        store
            .restore_snapshot(&key, &repo, &repo.join("node_modules"))
            .unwrap()
            .unwrap();

        let cfg = PrepareConfig::default().with_snapshot_store(store.root());
        let det = detect_project(&repo).unwrap();
        assert!(
            plan_prepare(&det, &cfg).steps.is_empty(),
            "valid store-side restore record must skip JS install"
        );

        // Tamper with a file inside node_modules without touching `.package-lock.json`.
        write_file(
            &repo,
            "node_modules/foo/index.js",
            "module.exports = 999;\n",
        );
        let plan_after_tamper = plan_prepare(&det, &cfg);
        assert_eq!(
            plan_after_tamper.steps.len(),
            1,
            "invalidated store-side restore record must trigger JS reinstall"
        );
        assert_eq!(plan_after_tamper.steps[0].program, "npm");
    }
}

#[cfg(unix)]
#[test]
fn p1_04_6_expo_execute_prepare_redetects_after_prebuild_and_runs_pod_install() {
    let tmp = TempDir::new().unwrap();
    let tool_bin = tmp.path().join("bin");
    let node_bin = tool_bin.join("node");
    let npm_bin = tool_bin.join("npm");
    let npx_bin = tool_bin.join("npx");
    let pod_bin = tool_bin.join("pod");
    let pod_log = tmp.path().join("pod-invocations.log");

    make_executable_script(&node_bin, "#!/bin/sh\nexit 0\n");
    make_executable_script(&npm_bin, "#!/bin/sh\nexit 0\n");
    make_executable_script(
        &pod_bin,
        &format!(
            "#!/bin/sh\nprintf 'CWD=%s|ARGS=%s\\n' \"$(pwd)\" \"$*\" >> '{}'\nexit 0\n",
            pod_log.display()
        ),
    );

    // Case A: `expo prebuild` generates BOTH `ios/Podfile` and `ios/Podfile.lock`
    // -> post-prebuild re-detection MUST switch `pod install` to `--deployment`!
    {
        make_executable_script(
            &npx_bin,
            "#!/bin/sh\nmkdir -p ios\nprintf \"platform :ios, '16.0'\\n\" > ios/Podfile\nprintf \"PODS:\\n  - Expo (52.0)\\n\" > ios/Podfile.lock\nexit 0\n",
        );

        let repo = tmp.path().join("expo-locked");
        let lock_body = r#"{"lockfileVersion":3,"packages":{"":{"name":"expo-locked"}}}"#;
        write_file(
            &repo,
            "package.json",
            r#"{"name":"expo-locked","dependencies":{"expo":"~52.0.0"}}"#,
        );
        write_file(&repo, "package-lock.json", lock_body);
        write_file(&repo, "node_modules/.package-lock.json", lock_body);

        let det = detect_project(&repo).unwrap();
        assert!(det.ios_dir.is_none());
        assert!(det.podfile.is_none());

        let host_env = BTreeMap::from([
            (
                "NODE_BINARY".to_string(),
                node_bin.to_string_lossy().into_owned(),
            ),
            (
                "POD_BINARY".to_string(),
                pod_bin.to_string_lossy().into_owned(),
            ),
            ("PATH".to_string(), tool_bin.to_string_lossy().into_owned()),
        ]);
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(tmp.path().join("hA"), host_env),
        );
        assert!(env.is_complete(), "unexpected env issues: {env:?}");

        let plan = plan_prepare_with_env(&det, &PrepareConfig::default(), Some(&env));
        assert!(plan.redetect_after_prebuild);
        assert_eq!(
            plan.snapshot_env_tag.as_deref(),
            Some(derive_env_tag_from_resolved_env(&env).as_str())
        );
        assert_eq!(plan.steps.len(), 2);
        assert!(matches!(plan.steps[0].kind, PrepareStepKind::ExpoPrebuild));
        assert!(matches!(
            plan.steps[1].kind,
            PrepareStepKind::CocoaPodsInstall {
                deployment_mode: false
            }
        ));

        let outcome = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap();
        assert_eq!(outcome.steps.len(), 2);
        assert_eq!(outcome.steps[0].step_name, "expo-prebuild-ios");
        assert_eq!(outcome.steps[1].step_name, "cocoapods-install-deployment");
        assert_eq!(outcome.steps[1].args, vec!["install", "--deployment"]);
        let log_content = fs::read_to_string(&pod_log).unwrap();
        assert!(
            log_content.contains("ARGS=install --deployment"),
            "expected pod install --deployment in log: {log_content}"
        );
    }

    // Case B: `expo prebuild` generates `ios/` WITHOUT a `Podfile` -> skips `pod install` cleanly!
    {
        fs::remove_file(&pod_log).unwrap();
        make_executable_script(&npx_bin, "#!/bin/sh\nmkdir -p ios/App.xcodeproj\nexit 0\n");

        let repo = tmp.path().join("expo-no-podfile");
        let lock_body = r#"{"lockfileVersion":3,"packages":{"":{"name":"expo-nopod"}}}"#;
        write_file(
            &repo,
            "package.json",
            r#"{"name":"expo-nopod","dependencies":{"expo":"~52.0.0"}}"#,
        );
        write_file(&repo, "package-lock.json", lock_body);
        write_file(&repo, "node_modules/.package-lock.json", lock_body);

        let det = detect_project(&repo).unwrap();
        let host_env = BTreeMap::from([
            (
                "NODE_BINARY".to_string(),
                node_bin.to_string_lossy().into_owned(),
            ),
            (
                "POD_BINARY".to_string(),
                pod_bin.to_string_lossy().into_owned(),
            ),
            ("PATH".to_string(), tool_bin.to_string_lossy().into_owned()),
        ]);
        let env = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(tmp.path().join("hB"), host_env),
        );
        let plan = plan_prepare(&det, &PrepareConfig::default());

        let outcome = execute_prepare(
            &plan,
            &env,
            &PrepareExecConfig::default(),
            &PrepareTrustPolicy::trusted(),
        )
        .unwrap();
        assert_eq!(outcome.steps.len(), 1);
        assert_eq!(outcome.steps[0].step_name, "expo-prebuild-ios");
        assert!(
            !pod_log.exists(),
            "pod must not run when expo prebuild generates no Podfile"
        );
    }
}

#[test]
fn p1_04_7_execute_prepare_rejects_node_version_pin_mismatch() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("pinned-rn");
    write_file(
        &repo,
        "package.json",
        r#"{"name":"pinned","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(&repo, "package-lock.json", "{}");
    write_file(&repo, ".nvmrc", "18\n");

    let home = tmp.path().join("home");
    let nvm22 = home.join(".nvm/versions/node/v22.10.0/bin");
    fs::create_dir_all(&nvm22).unwrap();
    #[cfg(unix)]
    {
        make_executable_script(&nvm22.join("node"), "#!/bin/sh\nexit 0\n");
        make_executable_script(&nvm22.join("npm"), "#!/bin/sh\nexit 0\n");
    }
    #[cfg(not(unix))]
    {
        fs::write(nvm22.join("node"), "").unwrap();
        fs::write(nvm22.join("npm"), "").unwrap();
    }

    let det = detect_project(&repo).unwrap();
    let env = resolve_build_env(&det, &EnvResolverConfig::hermetic(home, BTreeMap::new()));
    assert!(!env.is_complete());
    assert_eq!(env.version_mismatches.len(), 1);
    // Fix A: NODE_BINARY, PATH, and sibling npm remain populated (not dropped), with warning,
    // while strict `execute_prepare` still rejects with `ToolchainVersionMismatch`.
    assert!(env.vars.contains_key("NODE_BINARY"));
    assert!(
        env.missing_tools.is_empty(),
        "npm must not be falsely missing: {:?}",
        env.missing_tools
    );
    assert!(!env.warnings.is_empty());

    let plan = plan_prepare(&det, &PrepareConfig::default());
    let err = execute_prepare(
        &plan,
        &env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap_err();
    assert!(
        matches!(err, PrepareError::ToolchainVersionMismatch { .. }),
        "expected ToolchainVersionMismatch, got {err:?}"
    );
}

#[test]
fn p1_04_9_fix_c_plan_prepare_never_schedules_npm_ci_in_outer_dir_past_git_root() {
    let outer = TempDir::new().unwrap();
    write_file(outer.path(), "package.json", r#"{"name":"outer"}"#);
    write_file(outer.path(), "package-lock.json", "{}");

    let repo = outer.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    write_file(
        &repo,
        "package.json",
        r#"{"name":"inner-rn","dependencies":{"react-native":"0.76.0"}}"#,
    );

    let det = detect_project(&repo).unwrap();
    assert!(det.js_lockfile.is_none());
    let plan = plan_prepare(&det, &PrepareConfig::default());
    assert!(
        !plan
            .steps
            .iter()
            .any(|s| matches!(s.kind, PrepareStepKind::JsInstall { .. })),
        "must never schedule npm ci outside git repo root: {:?}",
        plan.steps
    );
}

#[test]
fn p1_04_9_fix_d_external_flutter_add_to_app_module_warns_and_skips_pub_get() {
    let outer = TempDir::new().unwrap();
    let host = outer.path().join("ios-host");
    fs::create_dir_all(host.join("HostApp.xcodeproj")).unwrap();
    write_file(
        &host,
        "Podfile",
        "platform :ios, '15.0'\nflutter_application_path = '../my_flutter'\nload File.join(flutter_application_path, '.ios', 'Flutter', 'podhelper.rb')\ntarget 'HostApp' do\n  install_all_flutter_pods(flutter_application_path)\nend\n",
    );
    write_file(&host, "Podfile.lock", "PODS:\n");
    write_file(&host, "Pods/Manifest.lock", "PODS:\n");

    let det = detect_project(&host).unwrap();
    assert_eq!(det.framework, FrameworkKind::Flutter);
    assert!(det.is_flutter_add_to_app);
    assert!(det.pubspec_yaml.is_none());

    let plan = plan_prepare(&det, &PrepareConfig::default());
    assert!(
        !plan
            .steps
            .iter()
            .any(|s| matches!(s.kind, PrepareStepKind::FlutterPubGet)),
        "must not plan `flutter pub get` in host root when Flutter module is external (`../my_flutter`): {:?}",
        plan.steps
    );
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("external Flutter module")),
        "expected warning about external Flutter module, got {:?}",
        plan.warnings
    );
}
