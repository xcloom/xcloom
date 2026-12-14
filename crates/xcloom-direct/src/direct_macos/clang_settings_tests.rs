use super::*;
use crate::direct_macos::clang_compile::compute_c_file_cache_key;
use crate::direct_macos::objc_fw::{
    build_c_source_compile_args, CSourceCompileArgsSpec, CTargetHeaderFingerprints,
};
use crate::direct_macos::perfile_cas::compute_c_perfile_base_key;
use crate::pbxproj_build::PbxSourceFile;
use crate::product_spec::live::{check_xcode_at_with_rules, test_specs, ActiveXcodeSpecs};
use crate::product_spec::xcspec::CertifiedRuleSet;
use crate::spm_graph::StatHashCache;
use std::path::PathBuf;
use std::sync::Arc;

fn m(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn clang_codegen_settings_follow_clang_xcspec_per_language() {
    assert_eq!(SETTINGS, rule_eval::CLANG_LAYER_A_CANONICAL_ORDER);
    use SourceLanguage::{Assembly, Cpp, ObjC, ObjCpp, C};
    let all = m(&[
        ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES"),
        ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES"),
        ("GCC_FAST_MATH", "YES"),
        ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO"),
    ]);
    let f = |t: &BTreeMap<String, String>, l: SourceLanguage, o: &str| {
        clang_codegen_setting_flags(t, &l, o, true)
    };
    assert_eq!(
        f(&all, C, "-O0"),
        ["-ffast-math", "-fstrict-aliasing", "-fvisibility=hidden"]
    );
    assert_eq!(
        f(&all, Cpp, "-O0"),
        [
            "-ffast-math",
            "-fstrict-aliasing",
            "-fvisibility=hidden",
            "-fvisibility-inlines-hidden",
        ]
    );
    assert_eq!(
        f(&all, ObjC, "-O0"),
        [
            "-fno-objc-exceptions",
            "-ffast-math",
            "-fstrict-aliasing",
            "-fvisibility=hidden",
        ]
    );
    assert_eq!(
        f(&all, ObjCpp, "-Os"),
        [
            "-fno-objc-exceptions",
            "-ffast-math",
            "-fstrict-aliasing",
            "-fvisibility=hidden",
            "-fvisibility-inlines-hidden",
        ]
    );
    // -Ofast already implies fast math (LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS).
    assert_eq!(
        f(&all, C, "-Ofast"),
        ["-fstrict-aliasing", "-fvisibility=hidden"]
    );

    // Defaults emit `-fstrict-aliasing` on C/C++/ObjC/ObjC++ (matching Xcode 27.2
    // `GCC_STRICT_ALIASING = YES`) and nothing on Assembly.
    let defaults = m(&[
        ("GCC_ENABLE_OBJC_EXCEPTIONS", "YES"),
        ("CLANG_MODULES_AUTOLINK", "YES"),
    ]);
    for l in [C, Cpp, ObjC, ObjCpp] {
        assert_eq!(
            f(&defaults, l.clone(), "-O0"),
            ["-fstrict-aliasing"],
            "{l:?}"
        );
    }
    assert!(f(&defaults, Assembly, "-O0").is_empty());

    // CLANG_MODULES_AUTOLINK = NO passes `-fno-autolink` across C/C++/ObjC/ObjC++ when
    // modules are enabled (matching `Clang.xcspec` `Condition = "$(CLANG_ENABLE_MODULES)"`),
    // and omits it when modules are disabled.
    let no_autolink = m(&[("CLANG_MODULES_AUTOLINK", "NO")]);
    for l in [C, Cpp, ObjC, ObjCpp] {
        assert_eq!(
            clang_codegen_setting_flags(&no_autolink, &l, "-O0", true),
            ["-fno-autolink", "-fstrict-aliasing"],
            "{l:?} with modules"
        );
        assert_eq!(
            clang_codegen_setting_flags(&no_autolink, &l, "-O0", false),
            ["-fstrict-aliasing"],
            "{l:?} without modules"
        );
    }

    // Non-boolean / unresolved CLANG_MODULES_AUTOLINK fails closed in `issues`.
    let bad = m(&[("CLANG_MODULES_AUTOLINK", "$(CUSTOM_AUTOLINK)")]);
    assert_eq!(
        issues(&bad),
        vec![(
            "CLANG_MODULES_AUTOLINK".to_string(),
            "$(CUSTOM_AUTOLINK)".to_string()
        )]
    );
}

#[test]
fn layer_a_clang_per_option_flip_changes_argv_and_both_clang_cache_keys() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let src_path = root.join("unit.mm");
    std::fs::write(&src_path, "int f() { return 1; }\n").unwrap();
    let mc = root.join("mc");
    let hdr_fps = CTargetHeaderFingerprints {
        with_pch: [7u8; 32],
        without_pch: [8u8; 32],
    };
    let tc_domain = [9u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let src = PbxSourceFile {
        path: src_path.clone(),
        language: SourceLanguage::ObjCpp,
        compiler_flags: Vec::new(),
    };

    let eval = |pairs: &[(&str, &str)]| {
        let mut tgt = crate::direct_macos::eligibility::tests::target(pairs);
        tgt.build_settings
            .entry("CLANG_ENABLE_MODULES".to_string())
            .or_insert_with(|| "YES".to_string());
        let (flags, unhashed, fp) = build_c_source_compile_args(&CSourceCompileArgsSpec {
            target: &tgt,
            src: &src,
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: Path::new("/SDK"),
            developer_dir: None,
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            source_root: root,
            shared_module_cache: &mc,
            generated_hdr_dir: None,
            effective_header_dirs: &[],
            framework_dirs: &[],
            dep_modulemaps: &[],
            own_framework_module_name: None,
            extra_c_defs: &[],
            extra_cflags: &[],
            extra_cxxflags: &[],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            hdr_fps: &hdr_fps,
        });
        let k_clang =
            compute_c_file_cache_key(&src_path, root, &flags, &tc_domain, &fp, Some(&stat_cache))
                .unwrap();
        let k_perfile = compute_c_perfile_base_key(
            &src_path,
            root,
            None,
            None,
            &flags,
            &unhashed,
            &tc_domain,
            &stat_cache,
            None,
        )
        .unwrap();
        (flags, k_clang, k_perfile)
    };

    let (base_flags, base_k_clang, base_k_perfile) = eval(&[]);
    assert!(base_flags.contains(&"-fstrict-aliasing".to_string()));
    assert!(!base_flags.contains(&"-fno-strict-aliasing".to_string()));

    let flips: &[(&str, &str, &[&str])] = &[
        ("GCC_STRICT_ALIASING", "NO", &["-fno-strict-aliasing"]),
        (
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
            "NO",
            &["-fno-typed-memory-operations"],
        ),
        (
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
            "YES",
            &["-ftyped-memory-operations"],
        ),
        (
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
            "NO",
            &["-fno-typed-cxx-new-delete", "-fno-typed-cxx-delete"],
        ),
        (
            "CLANG_OMIT_FRAME_POINTERS",
            "YES",
            &["-fomit-frame-pointer"],
        ),
        (
            "CLANG_OMIT_FRAME_POINTERS",
            "NO",
            &["-fno-omit-frame-pointer"],
        ),
        ("GCC_CHAR_IS_UNSIGNED_CHAR", "YES", &["-funsigned-char"]),
        ("GCC_ENABLE_ASM_KEYWORD", "NO", &["-fno-asm"]),
        ("GCC_ENABLE_BUILTIN_FUNCTIONS", "NO", &["-fno-builtin"]),
        ("GCC_SHORT_ENUMS", "YES", &["-fshort-enums"]),
        (
            "CLANG_ENABLE_CPP_STATIC_DESTRUCTORS",
            "NO",
            &["-fno-c++-static-destructors"],
        ),
        ("GCC_REUSE_STRINGS", "NO", &["-fwritable-strings"]),
        ("GCC_ENABLE_EXCEPTIONS", "YES", &["-fexceptions"]),
        (
            "CLANG_ENABLE_OBJC_ARC_EXCEPTIONS",
            "YES",
            &["-fobjc-arc-exceptions"],
        ),
        ("GCC_UNROLL_LOOPS", "YES", &["-funroll-loops"]),
        ("GCC_THREADSAFE_STATICS", "NO", &["-fno-threadsafe-statics"]),
    ];

    for &(setting, val, expected_flags) in flips {
        assert!(
            issues(&m(&[(setting, val)])).is_empty(),
            "{setting}={val} must have zero issues"
        );
        let (flags, k_clang, k_perfile) = eval(&[(setting, val)]);
        for ef in expected_flags {
            assert!(
                flags.iter().any(|f| f == ef),
                "{setting}={val} must emit {ef}, got {flags:?}"
            );
        }
        assert_ne!(
            flags, base_flags,
            "{setting}={val} must change emitted argv"
        );
        assert_ne!(
            k_clang, base_k_clang,
            "{setting}={val} must isolate clang CAS key"
        );
        assert_ne!(
            k_perfile, base_k_perfile,
            "{setting}={val} must isolate perfile-c CAS key"
        );
    }

    // Negative fail-closed cases:
    // 1. `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES` declares non-empty
    //    `AdditionalLinkerArgs` -> MUST fail closed.
    assert_eq!(
        issues(&m(&[(
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
            "YES"
        )])),
        vec![(
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT".to_string(),
            "YES".to_string()
        )]
    );
    // 2. `ENABLE_ENHANCED_SECURITY = YES` without overriding C++ typed allocators fails
    //    closed on `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES` (linker args);
    //    on non-simulator platforms without `ENABLE_POINTER_AUTHENTICATION = NO` it ALSO fails
    //    closed on `ENABLE_POINTER_AUTHENTICATION = YES` (`arm64e`); when typed allocators are
    //    overridden to `NO` or `compiler-default` (and `ENABLE_POINTER_AUTHENTICATION = NO` on
    //    device/macOS, or on iOS Simulator), it is admitted and emits both
    //    `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` and `-ftrivial-auto-var-init=zero`.
    let es_only = issues(&m(&[("ENABLE_ENHANCED_SECURITY", "YES")]));
    assert!(
        es_only
            .iter()
            .any(|(k, v)| k == "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT" && v == "YES"),
        "ENABLE_ENHANCED_SECURITY=YES without typed-allocator override must fail closed: {es_only:?}"
    );
    for override_val in ["NO", "compiler-default"] {
        let es_overridden = m(&[
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            (
                "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
                override_val,
            ),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", override_val),
        ]);
        // On iOS Simulator, Xcode never adds arm64e -> admitted.
        assert!(
            issues(&es_overridden).is_empty(),
            "iOS Simulator ENABLE_ENHANCED_SECURITY=YES + typed-allocator={override_val} must be admitted: {:?}",
            issues(&es_overridden)
        );
        // On iOS device / macOS, unset ENABLE_POINTER_AUTHENTICATION defaults to YES -> fails closed.
        for dev_plat in [ApplePlatform::Ios, ApplePlatform::MacOs] {
            let dev_issues = issues_for_context(&es_overridden, dev_plat, None);
            assert_eq!(
                dev_issues,
                vec![(
                    "ENABLE_POINTER_AUTHENTICATION".to_string(),
                    "YES".to_string()
                )],
                "{dev_plat:?} must fail closed on pointer authentication"
            );
        }
        // With ENABLE_POINTER_AUTHENTICATION = NO (like signal-ios), admitted on all platforms.
        let mut es_no_pa = es_overridden.clone();
        es_no_pa.insert("ENABLE_POINTER_AUTHENTICATION".into(), "NO".into());
        for plat in [
            ApplePlatform::IosSimulator,
            ApplePlatform::Ios,
            ApplePlatform::MacOs,
        ] {
            assert!(
                issues_for_context(&es_no_pa, plat, None).is_empty(),
                "{plat:?} with PA=NO must be admitted"
            );
        }
    }
    // Enhanced Security emits `-ftrivial-auto-var-init=zero` across C/ObjC/C++/ObjC++ and
    // `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` on C++/ObjC++ (or `_DEBUG` under
    // `GCC_OPTIMIZATION_LEVEL = 0`), isolating BOTH clang CAS keys.
    let (es_flags, es_k_clang, es_k_perfile) = eval(&[
        ("ENABLE_ENHANCED_SECURITY", "YES"),
        ("ENABLE_POINTER_AUTHENTICATION", "NO"),
        ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
    ]);
    assert!(es_flags.contains(&"-ftrivial-auto-var-init=zero".to_string()));
    assert!(es_flags.contains(&"-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST".to_string()));
    assert_ne!(es_k_clang, base_k_clang);
    assert_ne!(es_k_perfile, base_k_perfile);
    let (es_opt0_flags, _, _) = eval(&[
        ("ENABLE_ENHANCED_SECURITY", "YES"),
        ("ENABLE_POINTER_AUTHENTICATION", "NO"),
        ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ("GCC_OPTIMIZATION_LEVEL", "0"),
    ]);
    assert!(es_opt0_flags
        .contains(&"-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG".to_string()));
    assert!(es_opt0_flags.contains(&"-ftrivial-auto-var-init=zero".to_string()));
    // Strict `NO` stays admitted; non-strict boolean variants and `""` fail closed because
    // Xcode interpolates raw setting strings into helper macro names.
    assert!(issues(&m(&[("ENABLE_ENHANCED_SECURITY", "NO")])).is_empty());
    assert!(issues(&m(&[("CLANG_ENABLE_STACK_ZERO_INIT", "NO")])).is_empty());
    assert!(issues(&m(&[("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "NO")])).is_empty());
    for (k, bad) in [
        ("ENABLE_ENHANCED_SECURITY", ""),
        ("ENABLE_ENHANCED_SECURITY", "yes"),
        ("ENABLE_ENHANCED_SECURITY", "true"),
        ("ENABLE_ENHANCED_SECURITY", "1"),
        ("ENABLE_ENHANCED_SECURITY", "0"),
        ("ENABLE_ENHANCED_SECURITY", "no"),
        ("ENABLE_ENHANCED_SECURITY", "BOGUS"),
        ("CLANG_ENABLE_STACK_ZERO_INIT", ""),
        ("CLANG_ENABLE_STACK_ZERO_INIT", "yes"),
        ("CLANG_ENABLE_STACK_ZERO_INIT", "1"),
        ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "YES"),
        ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", ""),
        ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "yes"),
        ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "no"),
        ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "0"),
    ] {
        let got = issues(&m(&[(k, bad)]));
        assert!(
            got.iter().any(|(ik, _)| ik == k),
            "{k}={bad:?} must fail closed: {got:?}"
        );
    }

    // 3. Explicit empty string `""` on default-YES booleans and non-empty-default enums
    //    fails closed (matching Xcode's false/empty evaluation vs `$(inherited)` ambiguity).
    for key in [
        "GCC_STRICT_ALIASING",
        "GCC_THREADSAFE_STATICS",
        "GCC_ENABLE_BUILTIN_FUNCTIONS",
        "CLANG_OMIT_FRAME_POINTERS",
    ] {
        let got = issues(&m(&[(key, "")]));
        assert!(
            got.iter().any(|(k, _)| k == key),
            "{key}=\"\" must fail closed: {got:?}"
        );
    }

    // 4. Precedence parity with `Clang.xcspec`: `GCC_ENABLE_CPP_EXCEPTIONS = NO` +
    //    `GCC_ENABLE_EXCEPTIONS = YES` must emit `-fno-exceptions` BEFORE `-fexceptions`
    //    in `build_c_source_compile_args` (last flag wins -> C++ exceptions ON).
    for lang in [SourceLanguage::Cpp, SourceLanguage::ObjCpp] {
        let exc_src = PbxSourceFile {
            path: src_path.clone(),
            language: lang.clone(),
            compiler_flags: Vec::new(),
        };
        let exc_tgt = crate::direct_macos::eligibility::tests::target(&[
            ("GCC_ENABLE_CPP_EXCEPTIONS", "NO"),
            ("GCC_ENABLE_EXCEPTIONS", "YES"),
        ]);
        let (exc_flags, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
            target: &exc_tgt,
            src: &exc_src,
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: Path::new("/SDK"),
            developer_dir: None,
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            source_root: root,
            shared_module_cache: &mc,
            generated_hdr_dir: None,
            effective_header_dirs: &[],
            framework_dirs: &[],
            dep_modulemaps: &[],
            own_framework_module_name: None,
            extra_c_defs: &[],
            extra_cflags: &[],
            extra_cxxflags: &[],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            hdr_fps: &hdr_fps,
        });
        let no_exc_pos = exc_flags
            .iter()
            .position(|f| f == "-fno-exceptions")
            .unwrap_or_else(|| panic!("{lang:?}: missing -fno-exceptions in {exc_flags:?}"));
        let exc_pos = exc_flags
            .iter()
            .position(|f| f == "-fexceptions")
            .unwrap_or_else(|| panic!("{lang:?}: missing -fexceptions in {exc_flags:?}"));
        assert!(
            no_exc_pos < exc_pos,
            "{lang:?}: -fno-exceptions ({no_exc_pos}) must precede -fexceptions ({exc_pos}): {exc_flags:?}"
        );
    }

    // 5. Invalid enum / boolean / unresolved macro values fail closed.
    for (k, bad) in [
        ("GCC_STRICT_ALIASING", "MAYBE"),
        ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "bogus"),
        ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "$(FOO)"),
        ("CLANG_OMIT_FRAME_POINTERS", "never"),
    ] {
        let got = issues(&m(&[(k, bad)]));
        assert_eq!(got, vec![(k.to_string(), bad.to_string())], "{k}={bad}");
    }
}

#[test]
fn installed_live_certified_rules_drive_clang_settings_end_to_end() {
    let dd = std::env::var("DEVELOPER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/Applications/Xcode.app/Contents/Developer"));
    if !crate::product_spec::xcspec::spec_root(&dd).is_dir() {
        return;
    }
    let (comp, stores) = check_xcode_at_with_rules(&dd);
    let (ActiveXcodeSpecs::Compared { xcode_build, .. }, Some(store)) = (comp, stores.first())
    else {
        return;
    };
    let rules = CertifiedRuleSet::from_verified(xcode_build, store);
    if rules.options.is_empty() {
        return;
    }
    let _guard = test_specs::install_rules(Some(Arc::new(rules)));

    let signal_cfg = m(&[
        ("GCC_STRICT_ALIASING", "NO"),
        ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
    ]);
    assert!(issues(&signal_cfg).is_empty());
    assert_eq!(
        clang_codegen_setting_flags(&signal_cfg, &SourceLanguage::Cpp, "-O0", true),
        [
            "-fno-strict-aliasing",
            "-fno-typed-memory-operations",
            "-fno-typed-cxx-new-delete",
            "-fno-typed-cxx-delete",
        ]
    );
    assert_eq!(
        issues(&m(&[(
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
            "YES"
        )])),
        vec![(
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT".to_string(),
            "YES".to_string()
        )]
    );
}
