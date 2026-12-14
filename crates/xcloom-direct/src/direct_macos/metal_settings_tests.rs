use super::*;

fn m(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn settings_follow_metal_compiler_xcspec() {
    let root = Path::new("/P");
    let args = setting_args(
        &m(&[
            (
                "MTL_HEADER_SEARCH_PATHS",
                "$(inherited) Shaders/Include /P/abs/inc ${inherited}",
            ),
            ("MTL_PREPROCESSOR_DEFINITIONS", "A=1 $(B_DEF)"),
            ("B_DEF", "B"),
            ("MTL_LANGUAGE_REVISION", "Metal22"),
            ("MTL_FAST_MATH", "NO"),
            ("MTL_ENABLE_DEBUG_INFO", "INCLUDE_SOURCE"),
            ("MTL_OPTIMIZATION_LEVEL", "s"),
            ("MTL_COMPILER_FLAGS", "-Wno-unused-variable"),
        ]),
        ApplePlatform::IosSimulator,
        root,
    )
    .unwrap();
    assert_eq!(
        args,
        [
            "-I",
            "/P/Shaders/Include",
            "-I",
            "/P/abs/inc",
            "-DA=1",
            "-DB",
            "-std=ios-metal2.2",
            "-fmetal-math-mode=safe",
            "-fmetal-math-fp32-functions=precise",
            "-gline-tables-only",
            "-frecord-sources",
            "-Os",
            "-Wno-unused-variable"
        ]
    );
    assert!(records_source_paths(&args));
    let only = |pairs: &[(&str, &str)], p| setting_args(&m(pairs), p, root);
    // The defaults Xcode passes for every Metal compile.
    assert_eq!(
        only(&[], ApplePlatform::Ios).unwrap(),
        ["-fmetal-math-mode=fast", "-fmetal-math-fp32-functions=fast"]
    );
    let rev = |r: &str, p| only(&[("MTL_LANGUAGE_REVISION", r)], p).unwrap()[0].clone();
    assert_eq!(rev("Metal12", ApplePlatform::MacOs), "-std=macos-metal1.2");
    assert_eq!(rev("Metal31", ApplePlatform::MacOs), "-std=metal3.1");
    assert_eq!(rev("iOSMetal10", ApplePlatform::Ios), "-std=ios-metal1.0");
    // MTL_MATH_MODE / MTL_MATH_FP32_FUNCTIONS win over MTL_FAST_MATH.
    assert_eq!(
        only(
            &[
                ("MTL_FAST_MATH", "NO"),
                ("MTL_MATH_MODE", "RELAXED"),
                ("MTL_MATH_FP32_FUNCTIONS", "UseLanguageDefault"),
                ("MTL_ENABLE_MODULES", "NO"),
            ],
            ApplePlatform::Ios
        )
        .unwrap(),
        ["-fmetal-math-mode=relaxed", "-fmodules=none"]
    );
    for (k, v) in [
        ("MTL_LANGUAGE_REVISION", "Metal99"),
        ("MTL_HEADER_SEARCH_PATHS", "Shaders/**"),
        ("MTL_HEADER_SEARCH_PATHS", "${SHADER_ROOT}/inc"),
        ("MTL_FAST_MATH", "$(FAST)"),
        ("MTL_MATH_MODE", "fast"),
        ("MTL_ENABLE_DEBUG_INFO", "FULL"),
        ("MTL_COMPILER_FLAGS", "-I$(GEN)"),
    ] {
        assert!(only(&[(k, v)], ApplePlatform::Ios).is_err(), "{k} = {v}");
    }
}

#[test]
fn header_inputs_cover_source_dirs_and_search_paths() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for f in [
        "Shaders/Kernel.metal",
        "Shaders/Types.h",
        "Shaders/Sub/Deep.h",
        "Shaders/notes.txt",
        "Include/Config.h",
        "Include/build/Ignored.h",
        "Other/Unrelated.h",
    ] {
        fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
        fs::write(root.join(f), "x").unwrap();
    }
    let got = header_inputs(
        &m(&[("MTL_HEADER_SEARCH_PATHS", "Include")]),
        &[root.join("Shaders/Kernel.metal")],
        root,
    );
    assert_eq!(
        got,
        [
            root.join("Include/Config.h"),
            root.join("Shaders/Sub/Deep.h"),
            root.join("Shaders/Types.h"),
        ]
    );
}

#[test]
fn nothing_outside_the_project_is_read() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("P");
    let outside = td.path().join("Outside");
    fs::create_dir_all(root.join("Shaders")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root.join("Shaders/K.metal"), "x").unwrap();
    fs::write(root.join("Shaders/In.h"), "x").unwrap();
    fs::write(outside.join("Secret.h"), "x").unwrap();
    std::os::unix::fs::symlink(outside.join("Secret.h"), root.join("Shaders/Link.h")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("Shaders/LinkDir")).unwrap();
    let metal = [root.join("Shaders/K.metal")];

    // No Metal sources: nothing is walked, whatever the settings say.
    assert!(header_inputs(&m(&[("MTL_HEADER_SEARCH_PATHS", "/etc")]), &[], &root).is_empty());
    // Links out of the project are skipped.
    assert_eq!(
        header_inputs(&m(&[]), &metal, &root),
        [root.join("Shaders/In.h")]
    );
    // Search paths outside the project fall back and are not read.
    for dir in ["/etc", "../Outside", "Shaders/LinkDir"] {
        let s = m(&[("MTL_HEADER_SEARCH_PATHS", dir)]);
        assert!(
            setting_args(&s, ApplePlatform::Ios, &root).is_err(),
            "{dir}"
        );
        assert_eq!(
            header_inputs(&s, &metal, &root),
            [root.join("Shaders/In.h")],
            "{dir}"
        );
    }
}
