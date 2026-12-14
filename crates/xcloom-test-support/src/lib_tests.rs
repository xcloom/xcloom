use super::*;

#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
struct ScratchDir {
    path: PathBuf,
}

#[cfg(unix)]
impl ScratchDir {
    fn new(label: &str) -> Self {
        static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "xcloom-test-support-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn shebang_parser_accepts_safe_forms_and_rejects_unsafe_or_exotic() {
    assert_eq!(
        parse_shebang_trampoline("#!/bin/sh\necho hi\n").as_deref(),
        Some("#!/bin/sh\nexec /bin/sh \"${0}.xcloom_body\" \"$@\"\n")
    );
    assert_eq!(
        parse_shebang_trampoline("#! /bin/bash \necho hi\n").as_deref(),
        Some("#!/bin/sh\nexec /bin/bash \"${0}.xcloom_body\" \"$@\"\n")
    );
    assert_eq!(
        parse_shebang_trampoline("#!/usr/bin/env python3\nprint(1)\n").as_deref(),
        Some("#!/bin/sh\nexec /usr/bin/env python3 \"${0}.xcloom_body\" \"$@\"\n")
    );
    assert_eq!(
        parse_shebang_trampoline("#!/bin/sh -eu\necho hi\n").as_deref(),
        Some("#!/bin/sh\nexec /bin/sh -eu \"${0}.xcloom_body\" \"$@\"\n")
    );

    // Missing shebang, relative paths, traversal, shell injection, CR, `-c`, multi-arg.
    for bad in [
        "echo no-shebang\n",
        "#!\n",
        "#!sh\n",
        "#!/bin/../bin/sh\n",
        "#!/bin/sh;id\n",
        "#!/bin/sh$(id)\n",
        "#!/bin/sh\r\necho hi\n",
        "#!/bin/sh -c\n",
        "#!/usr/bin/env\necho hi\n",
        "#!/usr/bin/env   \necho hi\n",
        "#!/usr/bin/env -S bash -e\n",
        "#!/usr/bin/env FOO=1 sh\n",
        "#!/usr/bin/env sh extra\n",
        "#!/usr/bin/env /bin/sh\n",
    ] {
        assert!(
            parse_shebang_trampoline(bad).is_none(),
            "expected None for unsafe/exotic shebang: {bad:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn sh_trampoline_executes_and_forwards_arguments_verbatim() {
    let td = ScratchDir::new("sh-args");
    let script = td.path().join("echo_args.sh");
    write_cached_stub_script(
        &script,
        "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\"; done\n",
    );

    assert!(td.path().join("echo_args.sh.xcloom_body").is_file());
    let out = Command::new(&script)
        .args(["first", "with spaces", "$UNEXPANDED", "a'b\"c"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "[first]\n[with spaces]\n[$UNEXPANDED]\n[a'b\"c]\n"
    );
}

#[cfg(unix)]
#[test]
fn bash_shebang_runs_under_real_bash_not_bin_sh() {
    let td = ScratchDir::new("bash-shebang");
    let script = td.path().join("check_bash.sh");
    // Uses bash-only `[[ ... ]]` pattern matching, array indexing, and `$BASH_VERSION`.
    let body = "#!/bin/bash\n\
        set -euo pipefail\n\
        arr=(alpha beta \"$1\")\n\
        if [[ -n \"${BASH_VERSION:-}\" && \"${arr[2]}\" == foo* ]]; then\n\
            printf 'bash-ok:%s:%s\\n' \"${arr[1]}\" \"${arr[2]}\"\n\
        else\n\
            echo 'not-bash' >&2\n\
            exit 9\n\
        fi\n";
    write_cached_stub_script(&script, body);

    let linked_tramp = fs::read_to_string(&script).unwrap();
    assert!(
        linked_tramp.contains("exec /bin/bash "),
        "expected /bin/bash trampoline, got: {linked_tramp:?}"
    );

    let out = Command::new(&script).arg("foobar").output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "bash-ok:beta:foobar\n"
    );
}

#[cfg(unix)]
#[test]
fn env_shebang_dispatches_to_declared_interpreter() {
    let td = ScratchDir::new("env-shebang");

    // 1. `#!/usr/bin/env bash` verifies `/usr/bin/env` dispatch with bash-only features.
    let env_bash = td.path().join("env_bash.sh");
    write_cached_stub_script(
        &env_bash,
        "#!/usr/bin/env bash\n[[ -n \"${BASH_VERSION:-}\" ]] && printf 'env-bash:%s\\n' \"$1\"\n",
    );
    let tramp = fs::read_to_string(&env_bash).unwrap();
    assert!(
        tramp.contains("exec /usr/bin/env bash "),
        "expected env bash trampoline, got: {tramp:?}"
    );
    let out = Command::new(&env_bash).arg("arg42").output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "env-bash:arg42\n");

    // 2. `#!/usr/bin/env perl` (fast built-in non-shell interpreter; avoids ~1.5s Homebrew
    //    python3 startup overhead on every T0 workspace test run while exercising the exact
    //    same `/usr/bin/env <tool>` trampoline dispatch).
    let env_pl = td.path().join("env_pl.pl");
    write_cached_stub_script(
        &env_pl,
        "#!/usr/bin/env perl\nprint 'pl:' . join('|', @ARGV) . \"\\n\";\n",
    );
    let pl_tramp = fs::read_to_string(&env_pl).unwrap();
    assert!(
        pl_tramp.contains("exec /usr/bin/env perl "),
        "expected env perl trampoline, got: {pl_tramp:?}"
    );
    if Path::new("/usr/bin/perl").is_file() {
        let pl_out = Command::new(&env_pl)
            .args(["one", "two three"])
            .output()
            .unwrap();
        assert!(
            pl_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&pl_out.stderr)
        );
        assert_eq!(
            String::from_utf8(pl_out.stdout).unwrap(),
            "pl:one|two three\n"
        );
    }
}

#[cfg(unix)]
#[test]
fn missing_or_unsafe_shebang_falls_back_to_direct_local_executable() {
    let td = ScratchDir::new("fallback-shebang");
    let cache_base = td.path().join("cache");
    fs::create_dir_all(&cache_base).unwrap();

    // Missing shebang writes directly without creating `.xcloom_body` or touching cache.
    let no_shebang = td.path().join("no_shebang.sh");
    let raw_body = "echo direct-fallback\n";
    write_cached_stub_script_in(&cache_base, &no_shebang, raw_body);
    assert_eq!(fs::read_to_string(&no_shebang).unwrap(), raw_body);
    assert!(!td.path().join("no_shebang.sh.xcloom_body").exists());
    assert_eq!(
        fs::symlink_metadata(&no_shebang)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    // Unsafe shebang (metacharacters) also falls back to direct local copy.
    let unsafe_path = td.path().join("unsafe_shebang.sh");
    let unsafe_body = "#!/bin/sh;echo pwned\necho body\n";
    write_cached_stub_script_in(&cache_base, &unsafe_path, unsafe_body);
    assert_eq!(fs::read_to_string(&unsafe_path).unwrap(), unsafe_body);
    assert!(!td.path().join("unsafe_shebang.sh.xcloom_body").exists());

    // Overwriting a previously trampolined script with a non-shebang fallback cleans up `.xcloom_body`.
    let reuse = td.path().join("reuse.sh");
    write_cached_stub_script_in(&cache_base, &reuse, "#!/bin/sh\necho v1\n");
    assert!(td.path().join("reuse.sh.xcloom_body").is_file());
    write_cached_stub_script_in(&cache_base, &reuse, raw_body);
    assert_eq!(fs::read_to_string(&reuse).unwrap(), raw_body);
    assert!(!td.path().join("reuse.sh.xcloom_body").exists());
}

#[cfg(unix)]
#[test]
fn content_addressed_filenames_isolate_distinct_trampolines_without_collision() {
    let td = ScratchDir::new("content-hash");
    let cache_base = td.path().join("cache");
    fs::create_dir_all(&cache_base).unwrap();
    let uid = current_euid();

    let s_sh = td.path().join("a_sh.sh");
    let s_bash = td.path().join("b_bash.sh");
    let s_env = td.path().join("c_env.sh");
    write_cached_stub_script_in(&cache_base, &s_sh, "#!/bin/sh\necho sh\n");
    write_cached_stub_script_in(&cache_base, &s_bash, "#!/bin/bash\necho bash\n");
    write_cached_stub_script_in(&cache_base, &s_env, "#!/usr/bin/env sh\necho env\n");

    let t_sh = parse_shebang_trampoline("#!/bin/sh\necho sh\n").unwrap();
    let t_bash = parse_shebang_trampoline("#!/bin/bash\necho bash\n").unwrap();
    let t_env = parse_shebang_trampoline("#!/usr/bin/env sh\necho env\n").unwrap();

    let f_sh = cached_stub_filename("tramp", &t_sh);
    let f_bash = cached_stub_filename("tramp", &t_bash);
    let f_env = cached_stub_filename("tramp", &t_env);
    assert_ne!(f_sh, f_bash);
    assert_ne!(f_sh, f_env);
    assert_ne!(f_bash, f_env);

    let dir = cache_dir_path(&cache_base, EXEC_CACHE_PREFIX, uid);
    let ino_sh = fs::symlink_metadata(dir.join(&f_sh)).unwrap().ino();
    let ino_bash = fs::symlink_metadata(dir.join(&f_bash)).unwrap().ino();
    let ino_env = fs::symlink_metadata(dir.join(&f_env)).unwrap().ino();
    assert_eq!(fs::symlink_metadata(&s_sh).unwrap().ino(), ino_sh);
    assert_eq!(fs::symlink_metadata(&s_bash).unwrap().ino(), ino_bash);
    assert_eq!(fs::symlink_metadata(&s_env).unwrap().ino(), ino_env);
    assert_ne!(ino_sh, ino_bash);
    assert_ne!(ino_sh, ino_env);
    assert_ne!(ino_bash, ino_env);

    // A second `#!/bin/sh` script reuses the exact same cached inode.
    let s_sh_2 = td.path().join("a_sh_2.sh");
    write_cached_stub_script_in(&cache_base, &s_sh_2, "#!/bin/sh\necho sh2\n");
    assert_eq!(fs::symlink_metadata(&s_sh_2).unwrap().ino(), ino_sh);
}

#[cfg(unix)]
#[test]
fn tamper_checks_reject_compromised_dir_and_replace_tampered_stubs() {
    let uid = current_euid();
    let td = ScratchDir::new("tamper");
    let evil_stub = "#!/bin/sh\necho tampered\nexit 99\n";
    let expected_sh_tramp = parse_shebang_trampoline("#!/bin/sh\necho ok\n").unwrap();
    let sh_tramp_name = cached_stub_filename("tramp", &expected_sh_tramp);

    // 1. Symlink cache dir MUST be refused and fall back to direct local write.
    let base_sym = td.path().join("sym_base");
    fs::create_dir_all(&base_sym).unwrap();
    let target_dir = td.path().join("sym_target");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&target_dir)
        .unwrap();
    let sym_evil_path = target_dir.join(&sh_tramp_name);
    fs::write(&sym_evil_path, evil_stub).unwrap();
    fs::set_permissions(&sym_evil_path, fs::Permissions::from_mode(0o755)).unwrap();
    let sym_evil_ino = fs::symlink_metadata(&sym_evil_path).unwrap().ino();
    std::os::unix::fs::symlink(
        &target_dir,
        cache_dir_path(&base_sym, EXEC_CACHE_PREFIX, uid),
    )
    .unwrap();
    assert!(ensure_private_cache_dir(&base_sym, EXEC_CACHE_PREFIX, uid).is_none());
    let s1 = td.path().join("from_sym_dir.sh");
    write_cached_stub_script_in(&base_sym, &s1, "#!/bin/sh\necho ok-sym\n");
    let s1_meta = fs::symlink_metadata(&s1).unwrap();
    assert!(!s1_meta.file_type().is_symlink() && s1_meta.file_type().is_file());
    assert_eq!(s1_meta.permissions().mode() & 0o777, 0o755);
    assert_ne!(s1_meta.ino(), sym_evil_ino);
    assert_eq!(fs::read_to_string(&s1).unwrap(), "#!/bin/sh\necho ok-sym\n");
    assert!(!td.path().join("from_sym_dir.sh.xcloom_body").exists());
    assert_eq!(fs::symlink_metadata(&sym_evil_path).unwrap().nlink(), 1);
    assert_eq!(fs::read_to_string(&sym_evil_path).unwrap(), evil_stub);

    // 2. Mode 0755 (and 0777) cache dir MUST be refused and fall back to direct local write.
    for mode in [0o755u32, 0o777u32] {
        let base_wide = td.path().join(format!("wide_{mode:o}"));
        let wide_dir = cache_dir_path(&base_wide, EXEC_CACHE_PREFIX, uid);
        fs::create_dir_all(&wide_dir).unwrap();
        fs::set_permissions(&wide_dir, fs::Permissions::from_mode(mode)).unwrap();
        assert!(ensure_private_cache_dir(&base_wide, EXEC_CACHE_PREFIX, uid).is_none());
        let s = td.path().join(format!("from_wide_{mode:o}.sh"));
        write_cached_stub_script_in(&base_wide, &s, "#!/bin/sh\necho ok-wide\n");
        let s_meta = fs::symlink_metadata(&s).unwrap();
        assert!(!s_meta.file_type().is_symlink() && s_meta.file_type().is_file());
        assert_eq!(s_meta.permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read_to_string(&s).unwrap(), "#!/bin/sh\necho ok-wide\n");
        assert!(!td
            .path()
            .join(format!("from_wide_{mode:o}.sh.xcloom_body"))
            .exists());
    }

    // 3. Regular file at cache dir path MUST be refused and fall back cleanly.
    let base_file = td.path().join("file_base");
    fs::create_dir_all(&base_file).unwrap();
    fs::write(
        cache_dir_path(&base_file, EXEC_CACHE_PREFIX, uid),
        b"not-a-dir",
    )
    .unwrap();
    assert!(ensure_private_cache_dir(&base_file, EXEC_CACHE_PREFIX, uid).is_none());
    let s_file = td.path().join("from_file_dir.sh");
    write_cached_stub_script_in(&base_file, &s_file, "#!/bin/sh\necho ok-file\n");
    let s_file_meta = fs::symlink_metadata(&s_file).unwrap();
    assert!(!s_file_meta.file_type().is_symlink() && s_file_meta.file_type().is_file());
    assert_eq!(s_file_meta.permissions().mode() & 0o777, 0o755);
    assert_eq!(
        fs::read_to_string(&s_file).unwrap(),
        "#!/bin/sh\necho ok-file\n"
    );
    assert!(!td.path().join("from_file_dir.sh.xcloom_body").exists());

    // Prepare a clean 0700 cache dir for stub-level tamper tests.
    let base_ok = td.path().join("ok_base");
    fs::create_dir_all(&base_ok).unwrap();
    let ok_dir =
        ensure_private_cache_dir(&base_ok, EXEC_CACHE_PREFIX, uid).expect("clean 0700 dir");
    assert_eq!(
        fs::symlink_metadata(&ok_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let dst = ok_dir.join(&sh_tramp_name);

    // 4. Altered cached stub content MUST be rejected and atomically replaced with a new inode.
    fs::write(&dst, evil_stub).unwrap();
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    let altered_ino = fs::symlink_metadata(&dst).unwrap().ino();
    let s4 = td.path().join("after_altered.sh");
    write_cached_stub_script_in(&base_ok, &s4, "#!/bin/sh\necho ok-altered\n");
    let dst_meta4 = fs::symlink_metadata(&dst).unwrap();
    let s4_meta = fs::symlink_metadata(&s4).unwrap();
    assert!(!dst_meta4.file_type().is_symlink() && dst_meta4.file_type().is_file());
    assert_eq!(dst_meta4.permissions().mode() & 0o777, 0o755);
    assert_ne!(dst_meta4.ino(), altered_ino);
    assert_eq!(s4_meta.ino(), dst_meta4.ino());
    assert!(dst_meta4.nlink() >= 2);
    assert_eq!(fs::read_to_string(&dst).unwrap(), expected_sh_tramp);
    assert_eq!(fs::read_to_string(&s4).unwrap(), expected_sh_tramp);
    assert_eq!(
        fs::read_to_string(td.path().join("after_altered.sh.xcloom_body")).unwrap(),
        "#!/bin/sh\necho ok-altered\n"
    );

    // 5. Symlink cached stub MUST be rejected and replaced with a regular file (target untouched).
    fs::remove_file(&dst).unwrap();
    let evil_target = td.path().join("evil_target.sh");
    fs::write(&evil_target, evil_stub).unwrap();
    fs::set_permissions(&evil_target, fs::Permissions::from_mode(0o755)).unwrap();
    let evil_target_ino = fs::symlink_metadata(&evil_target).unwrap().ino();
    std::os::unix::fs::symlink(&evil_target, &dst).unwrap();
    let s5 = td.path().join("after_sym_stub.sh");
    write_cached_stub_script_in(&base_ok, &s5, "#!/bin/sh\necho ok-sym-stub\n");
    let dst_meta5 = fs::symlink_metadata(&dst).unwrap();
    let s5_meta = fs::symlink_metadata(&s5).unwrap();
    assert!(!dst_meta5.file_type().is_symlink() && dst_meta5.file_type().is_file());
    assert_eq!(dst_meta5.permissions().mode() & 0o777, 0o755);
    assert_ne!(dst_meta5.ino(), evil_target_ino);
    assert_eq!(s5_meta.ino(), dst_meta5.ino());
    assert!(dst_meta5.nlink() >= 2);
    assert_eq!(fs::read_to_string(&dst).unwrap(), expected_sh_tramp);
    assert_eq!(fs::read_to_string(&evil_target).unwrap(), evil_stub);
    assert_eq!(
        fs::read_to_string(td.path().join("after_sym_stub.sh.xcloom_body")).unwrap(),
        "#!/bin/sh\necho ok-sym-stub\n"
    );

    // 6. Mode 0777 cached stub MUST be rejected and replaced with a fresh mode 0755 inode.
    let wide_stub_ino = fs::symlink_metadata(&dst).unwrap().ino();
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(!valid_cached_stub(&dst, uid, expected_sh_tramp.as_bytes()));
    let s6 = td.path().join("after_mode777.sh");
    write_cached_stub_script_in(&base_ok, &s6, "#!/bin/sh\necho ok-mode777\n");
    let dst_meta6 = fs::symlink_metadata(&dst).unwrap();
    let s6_meta = fs::symlink_metadata(&s6).unwrap();
    assert!(!dst_meta6.file_type().is_symlink() && dst_meta6.file_type().is_file());
    assert_eq!(dst_meta6.permissions().mode() & 0o777, 0o755);
    assert_ne!(dst_meta6.ino(), wide_stub_ino);
    assert_eq!(s6_meta.ino(), dst_meta6.ino());
    assert!(dst_meta6.nlink() >= 2);
    assert_eq!(fs::read_to_string(&dst).unwrap(), expected_sh_tramp);
    assert_eq!(
        fs::read_to_string(td.path().join("after_mode777.sh.xcloom_body")).unwrap(),
        "#!/bin/sh\necho ok-mode777\n"
    );
}

#[cfg(unix)]
#[test]
fn noop_and_immutable_stub_share_cached_inode_without_sidecar() {
    let td = ScratchDir::new("immutable");
    let cache_base = td.path().join("cache");
    fs::create_dir_all(&cache_base).unwrap();
    let uid = current_euid();

    let n1 = td.path().join("noop1.sh");
    let n2 = td.path().join("noop2.sh");
    write_cached_stub_script_in(&cache_base, &n1, NOOP_SH_SCRIPT);
    write_cached_stub_script_in(&cache_base, &n2, NOOP_SH_SCRIPT);
    assert!(!td.path().join("noop1.sh.xcloom_body").exists());
    let n1_meta = fs::symlink_metadata(&n1).unwrap();
    let n2_meta = fs::symlink_metadata(&n2).unwrap();
    assert_eq!(n1_meta.ino(), n2_meta.ino());
    assert_eq!(n1_meta.permissions().mode() & 0o777, 0o755);
    assert!(n1_meta.nlink() >= 3);

    // Isolated cache base: verify content-addressed filename, mode, contents, and shared inode.
    let custom_stub = "#!/bin/sh\nread -r val < \"${0}.spec\"\nprintf 'spec=%s\\n' \"$val\"\n";
    let iso1 = td.path().join("iso_tool1");
    let iso2 = td.path().join("iso_tool2");
    link_cached_immutable_stub_in(&cache_base, &iso1, custom_stub);
    link_cached_immutable_stub_in(&cache_base, &iso2, custom_stub);

    let dir = cache_dir_path(&cache_base, EXEC_CACHE_PREFIX, uid);
    let expected_cache = dir.join(cached_stub_filename("exec", custom_stub));
    let cache_meta = fs::symlink_metadata(&expected_cache).unwrap();
    let iso1_meta = fs::symlink_metadata(&iso1).unwrap();
    let iso2_meta = fs::symlink_metadata(&iso2).unwrap();
    assert!(!cache_meta.file_type().is_symlink() && cache_meta.file_type().is_file());
    assert_eq!(cache_meta.permissions().mode() & 0o777, 0o755);
    assert_eq!(iso1_meta.ino(), cache_meta.ino());
    assert_eq!(iso2_meta.ino(), cache_meta.ino());
    assert!(cache_meta.nlink() >= 3);
    assert_eq!(fs::read_to_string(&iso1).unwrap(), custom_stub);
    assert!(!td.path().join("iso_tool1.xcloom_body").exists());

    // Public shared-cache path: execute via the persistent per-UID cache so warm T0 runs
    // reuse the already-scanned inode instead of paying a fresh syspolicyd scan.
    let c1 = td.path().join("tool1");
    let c2 = td.path().join("tool2");
    fs::write(td.path().join("tool1.spec"), "alpha\n").unwrap();
    fs::write(td.path().join("tool2.spec"), "beta\n").unwrap();
    link_cached_immutable_stub(&c1, custom_stub);
    link_cached_immutable_stub(&c2, custom_stub);
    assert_eq!(
        fs::symlink_metadata(&c1).unwrap().ino(),
        fs::symlink_metadata(&c2).unwrap().ino()
    );

    let o1 = Command::new(&c1).output().unwrap();
    let o2 = Command::new(&c2).output().unwrap();
    assert_eq!(String::from_utf8(o1.stdout).unwrap(), "spec=alpha\n");
    assert_eq!(String::from_utf8(o2.stdout).unwrap(), "spec=beta\n");
}

#[cfg(unix)]
#[test]
fn write_executable_via_child_writes_exact_bytes_and_reaps_on_error() {
    let td = ScratchDir::new("child-writer");
    let script = td.path().join("-weird $name 'quoted'.sh");
    let body = b"#!/bin/sh\nprintf 'child:%s\\n' \"$1\"\n";
    write_executable_via_child(&script, body).unwrap();

    let meta = fs::symlink_metadata(&script).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o755);
    assert_eq!(fs::read(&script).unwrap(), body);

    // Execute directly via kernel `execve` on Linux (the platform that uses this writer in
    // production tests and has no `syspolicyd` scan overhead per fresh inode); on macOS run
    // under `/bin/sh` so warm T0 runs stay well inside the 15s workspace test budget.
    #[cfg(target_os = "linux")]
    let out = Command::new(&script).arg("ok").output().unwrap();
    #[cfg(not(target_os = "linux"))]
    let out = Command::new("/bin/sh")
        .arg(&script)
        .arg("ok")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "child:ok\n");

    // Missing parent directory must return an error cleanly (reaping child).
    let bad = td.path().join("no-such-dir").join("stub.sh");
    assert!(write_executable_via_child(&bad, body).is_err());
}

#[cfg(unix)]
#[test]
fn concurrent_cold_cache_stub_creation_and_execution_never_hits_etxtbsy() {
    let td = ScratchDir::new("concurrent-etxtbsy");
    let base = td.path().to_path_buf();
    let handles: Vec<_> = (0..4)
        .map(|tid| {
            let thread_dir = base.join(format!("t{tid}"));
            let cache_base = thread_dir.join("cache");
            fs::create_dir_all(&cache_base).unwrap();
            std::thread::spawn(move || {
                for iter in 0..4 {
                    let script = thread_dir.join(format!("run_{iter}.sh"));
                    let body = if iter % 2 == 0 {
                        format!("#!/bin/sh\nprintf 't{tid}-i{iter}-%s\\n' \"$1\"\n")
                    } else {
                        format!("#!/usr/bin/env sh\nprintf 't{tid}-i{iter}-%s\\n' \"$1\"\n")
                    };
                    // On Linux, use a cold isolated cache per thread so concurrent cold
                    // trampoline writes overlap with sibling `fork`/`execve` calls and would
                    // immediately trigger `ETXTBSY` if the parent held writable FDs. On macOS,
                    // reuse the shared per-UID cache to avoid 8 serial `syspolicyd` scans.
                    #[cfg(target_os = "linux")]
                    write_cached_stub_script_in(&cache_base, &script, &body);
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = &cache_base;
                        write_cached_stub_script(&script, &body);
                    }
                    let out = Command::new(&script)
                        .arg("ok")
                        .output()
                        .unwrap_or_else(|e| {
                            panic!(
                                "spawn failed for {} (tid={tid}, iter={iter}): {e}",
                                script.display()
                            )
                        });
                    assert!(
                        out.status.success(),
                        "stderr: {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    assert_eq!(
                        String::from_utf8(out.stdout).unwrap(),
                        format!("t{tid}-i{iter}-ok\n")
                    );
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }
}
