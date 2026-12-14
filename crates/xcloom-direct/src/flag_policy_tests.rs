use super::*;
use proptest::prelude::*;

fn policy(trusted: bool) -> (tempfile::TempDir, FlagPathPolicy) {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let work = td.path().join("work");
    let sdk = td.path().join("sdk");
    for d in [&src, &work, &sdk] {
        std::fs::create_dir_all(d).unwrap();
    }
    let p = FlagPathPolicy {
        trusted,
        base_dir: src.clone(),
        read_roots: vec![src, sdk],
        write_roots: vec![work],
    };
    (td, p)
}

fn sw(s: &str) -> Vec<String> {
    crate::pbxproj_build::split_shell_words(s)
}

#[test]
fn untrusted_rejects_dependency_and_diagnostic_output_flags_in_all_forwarded_forms() {
    let (_td, p) = policy(false);
    for raw in [
        "-MD -MF /tmp/x/written.txt -MT 'ssh-ed25519 AAAA x'",
        "-MFrelative.d",
        "--serialize-diagnostics /tmp/d.dia",
        "-Xclang -dependency-file -Xclang /tmp/d",
        "-Wp,-MD,/tmp/d.d",
        "-Wp,-MMD,dep.d",
        "-fmodules-cache-path=/tmp/mc",
        "-working-directory /tmp",
        "-save-temps",
        "-ftime-trace=/tmp/trace.json",
    ] {
        let err =
            validate_flag_paths(&sw(raw), FlagDialect::Clang, &p, "OTHER_CFLAGS").unwrap_err();
        assert!(err.to_string().contains(FLAG_PATH_CODE), "{raw}: {err}");
    }
    for raw in [
        "-module-cache-path /tmp/m",
        "-serialize-diagnostics-path /tmp/d",
        "-emit-dependencies-path /tmp/d",
        "-Xfrontend -emit-loaded-module-trace-path -Xfrontend /tmp/t",
        "-Xcc -MF -Xcc /tmp/d",
        "-index-store-path /tmp/idx",
    ] {
        assert!(
            validate_flag_paths(&sw(raw), FlagDialect::Swift, &p, "OTHER_SWIFT_FLAGS").is_err(),
            "{raw}"
        );
    }
    for raw in [
        "-map /tmp/m",
        "-dependency_info /tmp/d",
        "--reproduce=/tmp/r.tar",
        "-Wl,-map,/tmp/m",
    ] {
        assert!(
            validate_flag_paths(&sw(raw), FlagDialect::Linker, &p, "OTHER_LDFLAGS").is_err(),
            "{raw}"
        );
    }
}

#[test]
fn untrusted_confines_read_flags_and_rejects_tool_selection() {
    let (_td, p) = policy(false);
    for raw in [
        "-include /etc/passwd",
        "-I/home/user/.ssh",
        "-ivfsoverlay /tmp/overlay.yaml",
        "-I ../../outside",
        "-fsanitize-ignorelist=/etc/shadow",
        "-Wa,-I/etc",
        "-B/tmp/evil",
        "-fuse-ld=/tmp/evil-ld",
        "--config=/tmp/evil.cfg",
        "-funknown-flag=/etc/hosts",
    ] {
        assert!(
            validate_flag_paths(&sw(raw), FlagDialect::Clang, &p, "OTHER_CFLAGS").is_err(),
            "{raw}"
        );
    }
    for raw in [
        "-Wl,-sectcreate,__DATA,__leak,/etc/hosts",
        "-sectcreate __DATA __leak /etc/hosts",
        "-force_load /usr/lib/../../etc/x.a",
        "-lto_library /tmp/evil.dylib",
    ] {
        assert!(
            validate_flag_paths(&sw(raw), FlagDialect::Linker, &p, "OTHER_LDFLAGS").is_err(),
            "{raw}"
        );
    }
    // Legitimate flags in an untrusted build.
    let src = p.base_dir.display().to_string();
    let ok_clang = format!(
        "-DROOT=/opt/x -Wall -fobjc-arc -Iinc -I{src}/inc -std=gnu11 -fuse-ld=lld -MD -MT foo -target arm64-apple-ios17.0 -ffile-prefix-map=/abs=."
    );
    validate_flag_paths(&sw(&ok_clang), FlagDialect::Clang, &p, "OTHER_CFLAGS").unwrap();
    validate_flag_paths(
        &sw("-DDEBUG -Onone -enable-upcoming-feature StrictConcurrency -Xcc -Iinc -module-name A"),
        FlagDialect::Swift,
        &p,
        "OTHER_SWIFT_FLAGS",
    )
    .unwrap();
    validate_flag_paths(
        &sw("-ObjC -lz -framework UIKit -Wl,-dead_strip -objc_abi_version 2 -rpath @executable_path/Frameworks"),
        FlagDialect::Linker,
        &p,
        "OTHER_LDFLAGS",
    )
    .unwrap();
}

#[test]
fn trusted_allows_reads_but_confines_writes_to_build_dirs() {
    let (_td, p) = policy(true);
    validate_flag_paths(
        &sw("-include /etc/hosts -I/opt/homebrew/include -B/opt/tools"),
        FlagDialect::Clang,
        &p,
        "OTHER_CFLAGS",
    )
    .unwrap();
    let w = p.write_roots[0].join("deps.d").display().to_string();
    validate_flag_paths(
        &sw(&format!("-MD -MF {w}")),
        FlagDialect::Clang,
        &p,
        "OTHER_CFLAGS",
    )
    .unwrap();
    for raw in [
        "-MD -MF /tmp/outside.d",
        "-save-temps",
        "-Wl,-map,/tmp/m.map",
    ] {
        assert!(
            validate_flag_paths(&sw(raw), FlagDialect::Clang, &p, "OTHER_CFLAGS").is_err(),
            "{raw}"
        );
    }
    assert!(validate_flag_paths(
        &sw("-module-cache-path ../escape"),
        FlagDialect::Swift,
        &p,
        "OTHER_SWIFT_FLAGS"
    )
    .is_err());
}

#[test]
fn rejects_plugin_flags_and_response_files_while_preserving_safe_macho_rpath() {
    let (_td, p) = policy(false);
    let (_td_t, p_trusted) = policy(true);

    // Dangerous plugin / config / linker-plugin flags rejected by validate_compiler_flags
    for bad in [
        "-fpass-plugin=/tmp/evil.so",
        "-fpass-plugin /tmp/evil.so",
        "-load /tmp/evil.dylib",
        "-plugin evil",
        "-add-plugin evil",
        "-fplugin=/tmp/evil.so",
        "-lto_library /tmp/evil.dylib",
        "--config /tmp/evil.cfg",
        "--config=/tmp/evil.cfg",
        "@evil.rsp",
        "-Wl,@evil.rsp",
        "-Xlinker @evil.rsp",
        "-rpath @evil.rsp",
        "@rpath/Standalone.framework",
    ] {
        assert!(
            crate::pbxproj_build::validate_compiler_flags(&sw(bad)).is_err(),
            "validate_compiler_flags must reject '{bad}'"
        );
    }

    // Legitimate Mach-O rpath / install_name tokens pass validate_compiler_flags & validate_flag_paths.
    for ok in [
        "-rpath @executable_path/Frameworks",
        "-install_name @rpath/Foo.framework/Foo",
        "-Wl,-rpath,@loader_path/Frameworks",
        "-Xlinker -rpath -Xlinker @executable_path/Frameworks",
    ] {
        crate::pbxproj_build::validate_compiler_flags(&sw(ok))
            .unwrap_or_else(|e| panic!("expected '{ok}' to pass validate_compiler_flags: {e}"));
        validate_flag_paths(&sw(ok), FlagDialect::Linker, &p, "OTHER_LDFLAGS")
            .unwrap_or_else(|e| panic!("expected '{ok}' to pass validate_flag_paths: {e}"));
    }

    // Response-file tokens rejected in validate_flag_paths even in trusted mode.
    for bad in [
        "@evil.rsp",
        "-D @evil.rsp",
        "-Wl,@evil.rsp",
        "-Xclang @evil.rsp",
        "-rpath @evil.rsp",
    ] {
        assert!(
            validate_flag_paths(&sw(bad), FlagDialect::Clang, &p_trusted, "OTHER_CFLAGS").is_err(),
            "validate_flag_paths must reject '{bad}'"
        );
    }

    // If a file literally exists at `<base_dir>/executable_path/Frameworks`, even
    // `-rpath @executable_path/Frameworks` MUST be rejected as a disguised response file!
    let decoy = p.base_dir.join("executable_path/Frameworks");
    std::fs::create_dir_all(decoy.parent().unwrap()).unwrap();
    std::fs::write(&decoy, "-fpass-plugin=/tmp/pwn.so\n").unwrap();
    assert!(
        validate_flag_paths(
            &sw("-rpath @executable_path/Frameworks"),
            FlagDialect::Linker,
            &p,
            "OTHER_LDFLAGS",
        )
        .is_err(),
        "existing file matching @executable_path/Frameworks must be rejected"
    );

    // Untrusted Clang flag_policy also blocks -load / -plugin / -add-plugin / -fplugin / -fpass-plugin.
    for bad in [
        "-load /tmp/p.so",
        "-plugin evil",
        "-add-plugin evil",
        "-fplugin=/tmp/p.so",
        "-fpass-plugin=/tmp/p.so",
    ] {
        assert!(
            validate_flag_paths(&sw(bad), FlagDialect::Clang, &p, "OTHER_CFLAGS").is_err(),
            "flag_policy must reject '{bad}'"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 40, max_shrink_iters: 64, failure_persistence: None, .. ProptestConfig::default() })]

    /// Any output-path flag pointing outside the build dirs is rejected in both modes,
    /// regardless of forwarding wrapper.
    #[test]
    fn output_flags_outside_build_dirs_always_rejected(
        idx in 0usize..6,
        wrap in 0usize..3,
        trusted in any::<bool>(),
        leaf in "[a-z]{1,8}",
    ) {
        let (_td, p) = policy(trusted);
        let path = format!("/tmp/xcloom-proptest-outside/{leaf}");
        let (flag, d) = [
            ("-MF", FlagDialect::Clang),
            ("-MJ", FlagDialect::Clang),
            ("--serialize-diagnostics", FlagDialect::Clang),
            ("-module-cache-path", FlagDialect::Swift),
            ("-serialize-diagnostics-path", FlagDialect::Swift),
            ("-map", FlagDialect::Linker),
        ][idx];
        let toks: Vec<String> = match (wrap, d) {
            (1, FlagDialect::Clang) => vec!["-Xclang".into(), flag.into(), "-Xclang".into(), path.clone()],
            (1, FlagDialect::Swift) => vec!["-Xfrontend".into(), flag.into(), "-Xfrontend".into(), path.clone()],
            (2, FlagDialect::Linker) => vec![format!("-Wl,{flag},{path}")],
            _ => vec![flag.into(), path.clone()],
        };
        let dialect = if wrap == 2 && d == FlagDialect::Linker { FlagDialect::Clang } else { d };
        prop_assert!(validate_flag_paths(&toks, dialect, &p, "prop").is_err());
    }
}
