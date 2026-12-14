use super::*;

#[test]
fn sandbox_mode_parses_and_untrusted_off_is_refused() {
    assert_eq!("auto".parse::<SandboxMode>().unwrap(), SandboxMode::Auto);
    assert_eq!(
        "required".parse::<SandboxMode>().unwrap(),
        SandboxMode::Required
    );
    assert_eq!("off".parse::<SandboxMode>().unwrap(), SandboxMode::Off);
    assert!("maybe".parse::<SandboxMode>().is_err());

    let none = SandboxProbe {
        backend: None,
        reason: "test host has no backend".into(),
    };
    let err = resolve_command_sandbox(SandboxMode::Off, false, SandboxRoots::default(), &none)
        .unwrap_err();
    assert!(err.to_string().contains(SANDBOX_REFUSED_CODE), "{err}");
    for mode in [SandboxMode::Auto, SandboxMode::Required] {
        let err = resolve_command_sandbox(mode, false, SandboxRoots::default(), &none).unwrap_err();
        assert!(err.to_string().contains(SANDBOX_UNAVAILABLE_CODE), "{err}");
    }
    let err = resolve_command_sandbox(SandboxMode::Required, true, SandboxRoots::default(), &none)
        .unwrap_err();
    assert!(err.to_string().contains(SANDBOX_UNAVAILABLE_CODE), "{err}");
    // Trusted auto/off never needs a backend.
    for mode in [SandboxMode::Auto, SandboxMode::Off] {
        let sb = resolve_command_sandbox(mode, true, SandboxRoots::default(), &none).unwrap();
        assert!(!sb.is_active());
    }
}

#[test]
fn repo_code_env_allowlist_never_passes_signing_or_cloud_secrets() {
    for k in [
        "XCLOOM_P12_PASSWORD",
        "MY_P12_PASS",
        "ASC_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "NPM_TOKEN",
        "SSH_AUTH_SOCK",
        "SIGNING_PASSWD",
        "DOCKER_CREDENTIAL",
        "SWIFTPM_ENABLE_PLUGINS",
    ] {
        assert!(!is_safe_repo_code_env_key(k), "{k} must be scrubbed");
    }
    for k in ["PATH", "HOME", "TMPDIR", "LANG", "SWIFTPM_CACHE_DIR"] {
        assert!(is_safe_repo_code_env_key(k), "{k} should pass");
    }
    let mut cmd = Command::new("/bin/true");
    cmd.env("XCLOOM_P12_PASSWORD", "hunter2");
    scrub_repo_code_env(&mut cmd);
    assert!(cmd
        .get_envs()
        .all(|(k, v)| k != "XCLOOM_P12_PASSWORD" || v.is_none()));
}

#[test]
fn real_path_resolution_follows_symlink_chains_and_dotdot() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("root");
    let outside = td.path().join("outside");
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    assert!(path_within_roots(
        &root.join("a/../a/x.h"),
        std::slice::from_ref(&root)
    ));
    assert!(!path_within_roots(
        &root.join("a/../../outside/x"),
        std::slice::from_ref(&root)
    ));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("a/l1")).unwrap();
        std::os::unix::fs::symlink(root.join("a/l1"), root.join("l2")).unwrap();
        assert!(!path_within_roots(
            &root.join("l2/secret"),
            std::slice::from_ref(&root)
        ));
    }
}

/// Sandbox confinement with a plain reader (`/bin/cat`): files inside the read roots are
/// readable, host files outside are not, and writes outside the write roots fail.
/// Runs on macOS (`sandbox-exec`) and Linux (`bwrap`); without a backend the probe must
/// report an explicit reason and `required` must fail.
#[cfg(all(
    any(target_os = "macos", target_os = "linux"),
    feature = "oracle-tests"
))]
#[test]
fn os_sandbox_blocks_host_reads_and_writes_outside_roots() {
    let probe = probe_sandbox_backend_uncached();
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let work = td.path().join("work");
    let outside = td.path().join("outside");
    for d in [&src, &work, &outside] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(src.join("in.txt"), "INSIDE").unwrap();
    fs::write(outside.join("secret.txt"), "HOST-SECRET").unwrap();
    let roots = SandboxRoots {
        read: vec![src.clone()],
        write: vec![work.clone()],
        private_tmp: Some(work.join("tmp")),
    };
    let Some(_) = probe.backend.as_ref() else {
        assert!(!probe.reason.is_empty());
        let err = resolve_command_sandbox(SandboxMode::Required, true, roots, &probe).unwrap_err();
        assert!(err.to_string().contains(SANDBOX_UNAVAILABLE_CODE));
        return;
    };
    let sb = resolve_command_sandbox(SandboxMode::Required, false, roots, &probe).unwrap();
    assert!(sb.is_active());
    let cat = Path::new("/bin/cat");
    let ok = sb
        .command(cat, &[src.join("in.txt").display().to_string()], Some(&src))
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "INSIDE");

    let denied = sb
        .command(
            cat,
            &[outside.join("secret.txt").display().to_string()],
            Some(&src),
        )
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(!String::from_utf8_lossy(&denied.stdout).contains("HOST-SECRET"));

    let sh = Path::new("/bin/sh");
    let w_in = sb
        .command(
            sh,
            &[
                "-c".into(),
                format!("echo ok > '{}'", work.join("o.txt").display()),
            ],
            Some(&src),
        )
        .status()
        .unwrap();
    assert!(w_in.success());
    let w_out = sb
        .command(
            sh,
            &[
                "-c".into(),
                format!("echo pwned > '{}'", outside.join("w.txt").display()),
            ],
            Some(&src),
        )
        .status()
        .unwrap();
    assert!(!w_out.success());
    assert!(!outside.join("w.txt").exists());
}

#[test]
fn sandbox_exec_disables_nested_swift_plugin_sandbox_only_when_outer_sandbox_active() {
    let sb = CommandSandbox {
        backend: Some(SandboxBackend::SandboxExec(PathBuf::from(
            "/usr/bin/sandbox-exec",
        ))),
        roots: SandboxRoots::default(),
    };
    let swiftc_cmd = sb.command(
        Path::new("/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc"),
        &["-c".into(), "A.swift".into()],
        None,
    );
    let swiftc_args: Vec<String> = swiftc_cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(swiftc_args.ends_with(&["-Xfrontend".to_string(), "-disable-sandbox".to_string()]));

    let fe_cmd = sb.command(
        Path::new("/usr/bin/swift-frontend"),
        &["-frontend".into(), "-c".into()],
        None,
    );
    let fe_args: Vec<String> = fe_cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(fe_args.last().map(String::as_str), Some("-disable-sandbox"));

    let clang_cmd = sb.command(Path::new("/usr/bin/clang"), &["-c".into()], None);
    let clang_args: Vec<String> = clang_cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(!clang_args.iter().any(|a| a == "-disable-sandbox"));

    let unsandboxed = CommandSandbox::none();
    let plain_cmd = unsandboxed.command(Path::new("/usr/bin/swiftc"), &["-c".into()], None);
    let plain_args: Vec<String> = plain_cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(!plain_args.iter().any(|a| a == "-disable-sandbox"));
}
