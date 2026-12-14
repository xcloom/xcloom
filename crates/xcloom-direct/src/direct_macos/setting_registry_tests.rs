use super::*;
use crate::direct_macos::eligibility::tests::target;
use crate::pbxproj_build::SourceLanguage;
use std::collections::BTreeSet;

fn owner_of(h: Handling) -> Option<Owner> {
    match h {
        Handling::Modeled(o) | Handling::Indirect(o) | Handling::Guarded(o) => Some(o),
        Handling::NoProductEffect => None,
    }
}

type Pairs<'a> = &'a [(&'a str, &'a str)];

#[test]
fn every_setting_is_registered_once() {
    let mut seen = BTreeSet::new();
    for (name, _) in SETTINGS {
        assert!(seen.insert(*name), "{name} is registered twice");
        if let Some((p, _)) = PREFIXES.iter().find(|(p, _)| name.starts_with(p)) {
            panic!("{name} is also covered by the prefix {p}");
        }
    }
}

/// What `owner` produces for `t`, as text: the arguments, entitlements, paths or modes its
/// settings change.
fn produce(owner: Owner, t: &ResolvedPbxTarget) -> String {
    use super::super::*;
    let s = &t.build_settings;
    let root = Path::new("/P");
    match owner {
        Clang => format!(
            "{:?}",
            clang_settings::clang_codegen_setting_flags(s, &SourceLanguage::ObjCpp, "-O0", true)
        ),
        AssetCatalog => format!(
            "{:?}",
            (
                actool_settings::standalone_icon_behavior(t, ApplePlatform::MacOs),
                actool_settings::extra_actool_flags(t),
                actool_settings::extra_actool_flags_for_platform(t, ApplePlatform::WatchOs),
                actool_settings::compress_pngs_for_developer_dir(
                    t,
                    ApplePlatform::IosSimulator,
                    None
                ),
                actool_settings::compress_pngs_for_developer_dir(t, ApplePlatform::MacOs, None),
            )
        ),
        Swift => format!(
            "{:?}",
            (
                swift_settings::swift_cxx_library_hardening_args(s),
                swift_settings::swift_enable_testability(s, false),
                swift_settings::swift_wholemodule_setting(s),
                swift_settings::swift_exclusivity_flag(s, "-O"),
                swift_settings::swift_library_evolution(s),
                swift_settings::swift_emit_module_interface(s),
                swift_settings::swift_package_name(s),
            )
        ),
        Link => format!(
            "{:?}",
            (
                link_settings::library_search_paths(s, root),
                link_settings::symbols_list_files(s, root),
                link_settings::reexport_args(s),
                link_settings::dylib_install_name(s, "K.framework/K"),
            )
        ),
        Metal => format!(
            "{:?}",
            metal_settings::setting_args(s, ApplePlatform::IosSimulator, root)
        ),
        Entitlements => format!("{:?}", entitlement_settings::entitlements_from_settings(s)),
        Signing => format!("{:?}", signing::hardened_runtime_requested(s)),
        InfoPlist => format!(
            "{:?}",
            (
                infoplist_preprocess::preprocess_enabled(s),
                infoplist_preprocess::preprocess_args(
                    s,
                    "arm64-apple-ios17.0-simulator",
                    Path::new("/SDK"),
                    Path::new("/P/Info.plist"),
                    Path::new("/W/Info.plist"),
                    infoplist_preprocess::prefix_header(s, root).as_deref(),
                ),
            )
        ),
        SourceFilter => format!(
            "{:?}",
            crate::pbxproj_build::SourceFileFilter::from_settings(s).map(|f| f.map(|f| {
                ["/P/MockA.swift", "/P/MockB.swift", "/P/Real.swift"].map(|p| f.keeps(Path::new(p)))
            }))
        ),
        Codegen => format!(
            "{:?}",
            (
                extra_compilers::codegen_mode(t, "COREML_CODEGEN_LANGUAGE"),
                extra_compilers::codegen_mode(t, "INTENTS_CODEGEN_LANGUAGE"),
            )
        ),
        Engine | Arch => unreachable!("{owner:?} is not probed"),
    }
}

/// `(setting, value, other settings it needs)`: a value that changes what the owner produces
/// (Modeled, Indirect) or that the owner reports (Guarded).
const VECTORS: &[(&str, &str, Pairs<'static>)] = &[
    ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast", &[]),
    ("CLANG_ENABLE_CPP_STATIC_DESTRUCTORS", "NO", &[]),
    ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO", &[]),
    ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO", &[]),
    ("CLANG_ENABLE_OBJC_ARC_EXCEPTIONS", "YES", &[]),
    ("CLANG_MODULES_AUTOLINK", "NO", &[]),
    ("CLANG_OMIT_FRAME_POINTERS", "YES", &[]),
    ("CLANG_TRIVIAL_AUTO_VAR_INIT", "zero", &[]),
    ("GCC_CHAR_IS_UNSIGNED_CHAR", "YES", &[]),
    ("GCC_ENABLE_ASM_KEYWORD", "NO", &[]),
    ("GCC_ENABLE_BUILTIN_FUNCTIONS", "NO", &[]),
    ("GCC_ENABLE_EXCEPTIONS", "YES", &[]),
    ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO", &[]),
    ("GCC_FAST_MATH", "YES", &[]),
    ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES", &[]),
    ("GCC_REUSE_STRINGS", "NO", &[]),
    ("GCC_SHORT_ENUMS", "YES", &[]),
    ("GCC_STRICT_ALIASING", "NO", &[]),
    ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES", &[]),
    ("GCC_THREADSAFE_STATICS", "NO", &[]),
    ("GCC_UNROLL_LOOPS", "YES", &[]),
    ("CLANG_ENABLE_STACK_ZERO_INIT", "YES", &[]),
    (
        "ENABLE_ENHANCED_SECURITY",
        "YES",
        &[
            ("ENABLE_POINTER_AUTHENTICATION", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ],
    ),
    ("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "YES", &[]),
    ("ENABLE_POINTER_AUTHENTICATION", "YES", &[]),
    ("ASSETCATALOG_COMPILER_COMPRESS_PNGS", "NO", &[]),
    ("COMPRESS_PNG_FILES", "NO", &[]),
    (
        "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
        "NO",
        &[],
    ),
    ("ASSETCATALOG_COMPILER_INCLUDE_STICKER_CONTENT", "YES", &[]),
    (
        "ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT",
        "YES",
        &[],
    ),
    ("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "all", &[]),
    (
        "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX",
        "com.example.sticker-pack.",
        &[],
    ),
    (
        "ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE",
        "extension",
        &[],
    ),
    (
        "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
        "enabled",
        &[],
    ),
    (
        "ASSETCATALOG_OTHER_FLAGS",
        "--enable-icon-stack-fallback-generation=disabled",
        &[],
    ),
    (
        "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES",
        "YES",
        &[],
    ),
    ("ENABLE_ON_DEMAND_RESOURCES", "YES", &[]),
    ("ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS", "level1", &[]),
    ("ON_DEMAND_RESOURCES_PREFETCH_ORDER", "level1", &[]),
    (
        "ASSETCATALOG_COMPILER_COMPLICATION_NAME",
        "Complication",
        &[],
    ),
    (
        "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH",
        "AppIcon.png",
        &[],
    ),
    (
        "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX",
        "com.example.lb.",
        &[],
    ),
    (
        "ASSETCATALOG_COMPILER_LEADERBOARD_SET_IDENTIFIER_PREFIX",
        "com.example.lbset.",
        &[],
    ),
    ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast", &[]),
    ("SWIFT_COMPILATION_MODE", "wholemodule", &[]),
    ("SWIFT_EMIT_MODULE_INTERFACE", "YES", &[]),
    ("SWIFT_ENABLE_LIBRARY_EVOLUTION", "YES", &[]),
    ("SWIFT_ENABLE_TESTABILITY", "YES", &[]),
    ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "on", &[]),
    ("SWIFT_PACKAGE_NAME", "pulse", &[]),
    ("SWIFT_WHOLE_MODULE_OPTIMIZATION", "YES", &[]),
    ("BUILD_LIBRARY_FOR_DISTRIBUTION", "YES", &[]),
    ("ENABLE_TESTABILITY", "YES", &[]),
    (
        "DYLIB_INSTALL_NAME_BASE",
        "@executable_path/../Frameworks",
        &[],
    ),
    ("EXPORTED_SYMBOLS_FILE", "exports.txt", &[]),
    ("LIBRARY_SEARCH_PATHS", "Vendor/lib", &[]),
    ("REEXPORTED_FRAMEWORK_NAMES", "Core", &[]),
    ("REEXPORTED_LIBRARY_NAMES", "z", &[]),
    ("UNEXPORTED_SYMBOLS_FILE", "hidden.txt", &[]),
    ("LD_DYLIB_INSTALL_NAME", "@loader_path/K", &[]),
    ("GENERATE_PROFILING_CODE", "YES", &[]),
    ("MACH_O_TYPE", "mh_object", &[]),
    (
        "SEPARATE_SYMBOL_EDIT",
        "YES",
        &[("EXPORTED_SYMBOLS_FILE", "exports.txt")],
    ),
    ("LD_ENTITLEMENTS_SECTION", "App.entitlements", &[]),
    ("LD_ENTITLEMENTS_SECTION_DER", "App.der", &[]),
    ("MTL_COMPILER_FLAGS", "-Wno-unused", &[]),
    ("MTL_ENABLE_DEBUG_INFO", "INCLUDE_SOURCE", &[]),
    ("MTL_ENABLE_MODULES", "YES", &[]),
    ("MTL_FAST_MATH", "NO", &[]),
    ("MTL_HEADER_SEARCH_PATHS", "Include", &[]),
    ("MTL_LANGUAGE_REVISION", "Metal31", &[]),
    ("MTL_MATH_FP32_FUNCTIONS", "PRECISE", &[]),
    ("MTL_MATH_MODE", "SAFE", &[]),
    ("MTL_OPTIMIZATION_LEVEL", "s", &[]),
    ("MTL_PREPROCESSOR_DEFINITIONS", "A=1", &[]),
    ("ENABLE_HARDENED_RUNTIME", "YES", &[]),
    ("CODE_SIGN_INJECT_BASE_ENTITLEMENTS", "NO", &[]),
    ("INFOPLIST_PREPROCESS", "YES", &[]),
    ("INFOPLIST_PREFIX_HEADER", "prefix.h", &[]),
    ("INFOPLIST_PREPROCESSOR_DEFINITIONS", "A=1", &[]),
    ("INFOPLIST_OTHER_PREPROCESSOR_FLAGS", "-traditional", &[]),
    ("EXCLUDED_SOURCE_FILE_NAMES", "Mock*", &[]),
    (
        "INCLUDED_SOURCE_FILE_NAMES",
        "MockA.swift",
        &[("EXCLUDED_SOURCE_FILE_NAMES", "Mock*")],
    ),
    ("COREML_CODEGEN_LANGUAGE", "Objective-C", &[]),
    ("INTENTS_CODEGEN_LANGUAGE", "None", &[]),
    ("EXCLUDED_ARCHS", "*", &[]),
];

/// The value an entitlement setting takes in its vector: folder settings are `readonly`.
fn entitlement_vector(name: &str) -> &'static str {
    if name.starts_with("ENABLE_FILE_ACCESS_") || name == "ENABLE_USER_SELECTED_FILES" {
        "readonly"
    } else {
        "YES"
    }
}

fn vector(name: &str) -> Option<(&'static str, Pairs<'static>)> {
    if lookup(name) == Some(Handling::Modeled(Entitlements)) {
        return Some((entitlement_vector(name), &[]));
    }
    VECTORS
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, v, base)| (*v, *base))
}

#[test]
fn each_registered_setting_changes_what_its_owner_produces() {
    for (name, _, _) in VECTORS {
        assert!(lookup(name).is_some(), "vector for unregistered {name}");
    }
    for (name, handling) in SETTINGS {
        let Some(owner) = owner_of(*handling).filter(|o| *o != Engine) else {
            continue;
        };
        let (value, base) =
            vector(name).unwrap_or_else(|| panic!("{name} ({handling:?}) has no vector"));
        let before = target(base);
        let mut with: Vec<(&str, &str)> = base.to_vec();
        with.push((name, value));
        let after = target(&with);
        // Match each platform-scoped guard to a platform where its `.xcspec` domain applies.
        let platform = match *name {
            "CODE_SIGN_INJECT_BASE_ENTITLEMENTS" => ApplePlatform::Ios,
            "ASSETCATALOG_COMPILER_COMPLICATION_NAME" => ApplePlatform::WatchOs,
            "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH"
            | "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX"
            | "ASSETCATALOG_COMPILER_LEADERBOARD_SET_IDENTIFIER_PREFIX" => ApplePlatform::TvOs,
            "LD_ENTITLEMENTS_SECTION" | "LD_ENTITLEMENTS_SECTION_DER" => {
                ApplePlatform::IosSimulator
            }
            _ => ApplePlatform::MacOs,
        };
        match handling {
            Handling::Guarded(_) => {
                assert!(
                    owner.issues(&before, platform).is_empty(),
                    "{name}: base already has issues"
                );
                assert!(
                    !owner.issues(&after, platform).is_empty(),
                    "{name} = {value} is not reported by {owner:?}"
                );
            }
            _ => {
                assert_ne!(
                    produce(owner, &before),
                    produce(owner, &after),
                    "{name} = {value} does not change what {owner:?} produces"
                );
                assert!(
                    owner.issues(&after, platform).is_empty(),
                    "{name} = {value}: {:?}",
                    owner.issues(&after, platform)
                );
            }
        }
    }
}

/// Literals in owner modules that are not settings: context values read while expanding
/// (`$(SRCROOT)`, toolchain directories, build-product directories) and enumeration values.
const NOT_SETTINGS: &[&str] = &[
    "SRCROOT",
    "EXECUTABLE_PATH",
    "PLATFORM_NAME",
    "SDKROOT",
    "SDK_DIR",
    "TOOLCHAIN_DIR",
    "DT_TOOLCHAIN_DIR",
    "DEVELOPER_DIR",
    "PLATFORM_DIR",
    "PLATFORM_DEVELOPER_DIR",
    "BUILT_PRODUCTS_DIR",
    "CONFIGURATION_BUILD_DIR",
    "TARGET_BUILD_DIR",
    "BUILD_DIR",
    "BUILD_ROOT",
    "SYMROOT",
    "OBJROOT",
    "PODS_BUILD_DIR",
    "PODS_CONFIGURATION_BUILD_DIR",
    "PODS_XCFRAMEWORKS_BUILD_DIR",
    "XCLOOM_INFOPLIST_PREPROCESSED_FROM",
    "OTHER_LDFLAGS",
    "SWIFT_UPCOMING_FEATURE_",
    "INCLUDE_SOURCE",
    "STDLIB",
    "FAST",
    "SAFE",
    "PRECISE",
    "RELAXED",
    "MIGRATE",
    "YES",
    "NO",
];

#[test]
fn owner_modules_read_only_their_registered_settings() {
    let modules: &[(Owner, &str, &str)] = &[
        (
            Clang,
            "clang_settings.rs",
            include_str!("clang_settings.rs"),
        ),
        (
            AssetCatalog,
            "actool_settings.rs",
            include_str!("actool_settings.rs"),
        ),
        (
            Swift,
            "swift_settings.rs",
            include_str!("swift_settings.rs"),
        ),
        (Link, "link_settings.rs", include_str!("link_settings.rs")),
        (
            Metal,
            "metal_settings.rs",
            include_str!("metal_settings.rs"),
        ),
        (
            Entitlements,
            "entitlement_settings.rs",
            include_str!("entitlement_settings.rs"),
        ),
        (
            InfoPlist,
            "infoplist_preprocess.rs",
            include_str!("infoplist_preprocess.rs"),
        ),
        (
            SourceFilter,
            "source_filter.rs",
            include_str!("../pbxproj_build/plan/source_filter.rs"),
        ),
    ];
    for (owner, file, src) in modules {
        let code = src.split("#[cfg(test)]").next().unwrap();
        let mut read = 0;
        for lit in code.split('"').skip(1).step_by(2) {
            let is_name = lit.len() > 2
                && lit.starts_with(|c: char| c.is_ascii_uppercase())
                && lit
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !is_name || NOT_SETTINGS.contains(&lit) {
                continue;
            }
            read += 1;
            assert_eq!(
                lookup(lit).and_then(owner_of),
                Some(*owner),
                "{file} reads {lit}, which is not registered to {owner:?}"
            );
        }
        assert!(
            read > 0,
            "{file}: no setting names found; is the scan broken?"
        );
    }
}

/// `Owner::Engine` settings have no per-value checks; this at least keeps each one read: its
/// name appears as a string literal in the engine's sources outside this table, or the entry is
/// dead and must go.
#[test]
fn engine_owned_settings_are_still_read() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut blob = String::new();
    let mut stack = vec![src];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                if !p.ends_with("product_spec") {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "rs")
                && !p.ends_with("setting_registry.rs")
                && !p.ends_with("setting_registry_tests.rs")
            {
                blob.push_str(&std::fs::read_to_string(&p).unwrap());
            }
        }
    }
    let mut checked = 0;
    for (name, handling) in SETTINGS {
        if owner_of(*handling) == Some(Engine) {
            checked += 1;
            assert!(
                blob.contains(&format!("\"{name}\"")),
                "{name} is registered to the engine but nothing reads it"
            );
        }
    }
    assert!(checked > 20, "only {checked} engine-owned settings checked");
}

#[test]
fn domain_extension_options_are_classified_and_platform_scoped() {
    use crate::direct_macos::eligibility::{platform_inputs, unmodeled_setting_inputs};
    use ApplePlatform::*;

    // All 7 options introduced by the 5 domain-extension `.xcspec` files are classified in the
    // registry so unrelated platforms never suffer false-positive `[unmodeled-setting]` fallbacks.
    for opt in [
        "LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS",
        "ASSETCATALOG_COMPILER_COMPLICATION_NAME",
        "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH",
        "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX",
        "ASSETCATALOG_COMPILER_LEADERBOARD_SET_IDENTIFIER_PREFIX",
        "LD_ENTITLEMENTS_SECTION",
        "LD_ENTITLEMENTS_SECTION_DER",
    ] {
        assert!(
            lookup(opt).is_some(),
            "domain-extension option {opt} must be classified in setting_registry::SETTINGS"
        );
    }

    // On iOS Simulator: DarwinLibtool warning toggle + watchOS/tvOS/visionOS asset-catalog options
    // must produce zero `[unmodeled-setting]` issues across both unregistered and platform checks.
    let ios_sim_ok = target(&[
        ("LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS", "YES"),
        ("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "Complication"),
        (
            "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH",
            "AppIcon.png",
        ),
        (
            "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX",
            "com.example.lb.",
        ),
        (
            "ASSETCATALOG_COMPILER_LEADERBOARD_SET_IDENTIFIER_PREFIX",
            "com.example.lbset.",
        ),
    ]);
    assert!(unmodeled_setting_inputs([&ios_sim_ok], IosSimulator).is_empty());
    assert!(
        platform_inputs([&ios_sim_ok], IosSimulator).is_empty(),
        "expected no false positives on iOS Simulator: {:?}",
        platform_inputs([&ios_sim_ok], IosSimulator)
    );

    // On their active domains, each non-NoProductEffect domain-extension option fails closed via
    // `platform_inputs` (`unmodeled-setting`), and stays silent on unrelated platforms.
    let setting_issues = |t: &ResolvedPbxTarget, p: ApplePlatform| {
        platform_inputs([t], p)
            .into_iter()
            .filter(|u| u.category == "unmodeled-setting")
            .collect::<Vec<_>>()
    };

    // `ASSETCATALOG_COMPILER_COMPLICATION_NAME` is modeled on watchOS (passes `--complication`),
    // fails closed on unresolved macros or flag-like values, and is ignored on non-watchOS.
    let comp = target(&[("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "Complication")]);
    assert!(setting_issues(&comp, WatchOs).is_empty());
    assert!(setting_issues(&comp, Ios).is_empty());
    let bad_comp = target(&[("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "$(CUSTOM_COMP)")]);
    assert_eq!(setting_issues(&bad_comp, WatchOs).len(), 1);
    assert!(setting_issues(&bad_comp, Ios).is_empty());
    let flag_comp = target(&[("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "--output-format")]);
    assert_eq!(setting_issues(&flag_comp, WatchOs).len(), 1);
    assert!(setting_issues(&flag_comp, Ios).is_empty());

    let flat = target(&[(
        "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH",
        "AppIcon.png",
    )]);
    assert_eq!(setting_issues(&flat, TvOs).len(), 1);
    assert_eq!(setting_issues(&flat, VisionOs).len(), 1);
    assert!(setting_issues(&flat, IosSimulator).is_empty());

    let lb = target(&[
        (
            "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX",
            "com.example.lb.",
        ),
        (
            "ASSETCATALOG_COMPILER_LEADERBOARD_SET_IDENTIFIER_PREFIX",
            "com.example.lbset.",
        ),
    ]);
    assert_eq!(setting_issues(&lb, TvOs).len(), 2);
    assert!(setting_issues(&lb, MacOs).is_empty());

    let ent = target(&[
        ("LD_ENTITLEMENTS_SECTION", "App.entitlements"),
        ("LD_ENTITLEMENTS_SECTION_DER", "App.der"),
    ]);
    assert_eq!(setting_issues(&ent, IosSimulator).len(), 2);
    assert!(setting_issues(&ent, Ios).is_empty());
    assert!(setting_issues(&ent, MacOs).is_empty());

    // Target-SDK platform scoping: a watchOS companion target with `SDKROOT = watchos` inside an
    // iOS Simulator build resolves to WatchOs — accepting modeled `Complication` while failing
    // closed on unresolved `$(CUSTOM_COMP)` — while an iOS target ignores watchOS-only keys.
    let watch_companion_ok = target(&[
        ("SDKROOT", "watchos"),
        ("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "Complication"),
    ]);
    assert!(
        setting_issues(&watch_companion_ok, IosSimulator).is_empty(),
        "valid watchOS complication name must be accepted on watchOS companion"
    );
    let watch_companion_bad = target(&[
        ("SDKROOT", "watchos"),
        ("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "$(CUSTOM_COMP)"),
    ]);
    let watch_issues = setting_issues(&watch_companion_bad, IosSimulator);
    assert!(
        watch_issues
            .iter()
            .any(|u| u.item.contains("ASSETCATALOG_COMPILER_COMPLICATION_NAME")),
        "watchOS companion target in an iOS build must fail closed on unresolved complication setting, got {watch_issues:?}"
    );
    let ios_app = target(&[
        ("SDKROOT", "iphoneos"),
        ("ASSETCATALOG_COMPILER_COMPLICATION_NAME", "$(CUSTOM_COMP)"),
    ]);
    assert!(setting_issues(&ios_app, IosSimulator).is_empty());

    // A macOS helper target (`SDKROOT = macosx`) inside an iOS Simulator build is NOT under the
    // `embedded-simulator` domain, so `LD_ENTITLEMENTS_SECTION` does not false-positive there.
    let mac_helper = target(&[
        ("SDKROOT", "macosx"),
        ("LD_ENTITLEMENTS_SECTION", "Helper.entitlements"),
    ]);
    assert!(setting_issues(&mac_helper, IosSimulator).is_empty());

    // Malformed non-boolean / unresolved `CLANG_ENABLE_MODULES` or `DEFINES_MODULE` fails closed
    // in preflight via `Owner::Engine`, while valid Xcode boolean spellings remain accepted.
    for (k, bad) in [
        ("CLANG_ENABLE_MODULES", "$(CUSTOM_MOD)"),
        ("CLANG_ENABLE_MODULES", "$(FOO)"),
        ("CLANG_ENABLE_MODULES", "MAYBE"),
        ("CLANG_ENABLE_MODULES", "2"),
        ("DEFINES_MODULE", "BOGUS"),
    ] {
        let bad_t = target(&[(k, bad)]);
        let bad_issues = setting_issues(&bad_t, IosSimulator);
        assert!(
            bad_issues.iter().any(|u| u.item == format!("{k} = {bad}")),
            "expected {k} = {bad} to fail closed in platform_inputs, got {bad_issues:?}"
        );
    }
    for ok_val in ["YES", "NO", "true", "false", "1", "0"] {
        let ok_t = target(&[("CLANG_ENABLE_MODULES", ok_val), ("DEFINES_MODULE", ok_val)]);
        assert!(
            setting_issues(&ok_t, IosSimulator).is_empty(),
            "valid boolean {ok_val:?} must not fail closed"
        );
    }
}

#[test]
fn manual_modeled_settings_count_ratchet() {
    const EXPECTED_MANUAL_MODELED_SETTINGS: usize = 93;
    let certified_layer_a: BTreeSet<&str> =
        crate::product_spec::rule_eval::CERTIFIED_LAYER_A_ORDER_GROUPS
            .iter()
            .flat_map(|group| group.iter().copied())
            .collect();
    assert!(
        !certified_layer_a.is_empty(),
        "CERTIFIED_LAYER_A_ORDER_GROUPS must be non-empty"
    );
    for name in &certified_layer_a {
        assert!(
            SETTINGS
                .iter()
                .any(|(n, h)| *n == *name && matches!(h, Handling::Modeled(_))),
            "Layer A certified setting {name} must be registered as Handling::Modeled in SETTINGS"
        );
    }
    let manual: Vec<&str> = SETTINGS
        .iter()
        .chain(PREFIXES.iter())
        .filter_map(|(name, handling)| match handling {
            Handling::Modeled(_) if !certified_layer_a.contains(name) => Some(*name),
            _ => None,
        })
        .collect();
    assert!(
        manual.len() <= EXPECTED_MANUAL_MODELED_SETTINGS,
        "manual Modeled(...) settings outside Layer A grew to {} (ceiling {}): {:?}. \
         Route new pure Xcode flags through Layer A `.xcspec` rules instead of adding manual entries.",
        manual.len(),
        EXPECTED_MANUAL_MODELED_SETTINGS,
        manual
    );
    assert_eq!(
        manual.len(),
        EXPECTED_MANUAL_MODELED_SETTINGS,
        "manual Modeled(...) settings outside Layer A dropped from {} to {}; \
         lower EXPECTED_MANUAL_MODELED_SETTINGS in setting_registry_tests.rs to lock the ratchet.",
        EXPECTED_MANUAL_MODELED_SETTINGS,
        manual.len()
    );
}
