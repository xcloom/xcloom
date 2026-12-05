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
            clang_settings::clang_codegen_setting_flags(s, &SourceLanguage::ObjCpp, "-O0")
        ),
        Swift => format!(
            "{:?}",
            (
                swift_settings::swift_enable_testability(s, false),
                swift_settings::swift_wholemodule_setting(s),
                swift_settings::swift_exclusivity_flag(s, "-O"),
                swift_settings::swift_library_evolution(s),
                swift_settings::swift_emit_module_interface(s),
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
    ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO", &[]),
    ("GCC_FAST_MATH", "YES", &[]),
    ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES", &[]),
    ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES", &[]),
    ("SWIFT_COMPILATION_MODE", "wholemodule", &[]),
    ("SWIFT_EMIT_MODULE_INTERFACE", "YES", &[]),
    ("SWIFT_ENABLE_LIBRARY_EVOLUTION", "YES", &[]),
    ("SWIFT_ENABLE_TESTABILITY", "YES", &[]),
    ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "on", &[]),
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
    (
        "SEPARATE_SYMBOL_EDIT",
        "YES",
        &[("EXPORTED_SYMBOLS_FILE", "exports.txt")],
    ),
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
        // Device platform for the base-entitlement guard, macOS for the rest.
        let platform = if *name == "CODE_SIGN_INJECT_BASE_ENTITLEMENTS" {
            ApplePlatform::Ios
        } else {
            ApplePlatform::MacOs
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
