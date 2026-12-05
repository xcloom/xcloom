use super::*;
use crate::config::XCLoomRepoConfig;

#[test]
fn names_match_all_and_every_name_and_alias_round_trips() {
    assert_eq!(ApplePlatform::ALL.map(|p| p.as_str()), ApplePlatform::NAMES);
    let mut seen = std::collections::BTreeSet::new();
    for p in ApplePlatform::ALL {
        for name in std::iter::once(p.as_str()).chain(p.aliases().iter().copied()) {
            assert!(seen.insert(name), "{name} is listed for two platforms");
            assert_eq!(name.parse::<ApplePlatform>(), Ok(p), "{name}");
            let shouted = format!("  {}  ", name.to_ascii_uppercase());
            assert_eq!(shouted.parse::<ApplePlatform>(), Ok(p), "{shouted}");
        }
    }
    // Names the docs and older flags use.
    for (name, p) in [
        ("ipados", ApplePlatform::Ios),
        ("iphoneos", ApplePlatform::Ios),
        ("sim", ApplePlatform::IosSimulator),
        ("xros", ApplePlatform::VisionOs),
        ("appletvos", ApplePlatform::TvOs),
        ("macosx", ApplePlatform::MacOs),
        ("watch_os", ApplePlatform::WatchOs),
    ] {
        assert_eq!(name.parse::<ApplePlatform>(), Ok(p), "{name}");
    }
}

#[test]
fn unknown_platform_is_an_error_never_ios() {
    let err = "banana".parse::<ApplePlatform>().unwrap_err();
    assert_eq!(err.suggestion, None);
    assert_eq!(
        err.to_string(),
        "unknown platform 'banana'; valid platforms: ios, ios-simulator, macos, visionos, tvos, watchos"
    );
    for bad in ["android", "linux", "ios simulator x", "watchsimulator"] {
        assert!(bad.parse::<ApplePlatform>().is_err(), "{bad}");
    }
    let empty = "  ".parse::<ApplePlatform>().unwrap_err();
    assert!(empty
        .to_string()
        .starts_with("platform is empty; valid platforms: ios,"));
}

#[test]
fn typos_suggest_the_canonical_name() {
    for (typo, want) in [
        ("ios-simualtor", "ios-simulator"),
        ("IOS-SIMULATR", "ios-simulator"),
        ("iphonesimualtor", "ios-simulator"),
        ("macso", "macos"),
        ("visonos", "visionos"),
        ("tvso", "tvos"),
        ("wathcos", "watchos"),
    ] {
        let err = typo.parse::<ApplePlatform>().unwrap_err();
        assert_eq!(err.suggestion, Some(want), "{typo}");
        assert!(
            err.to_string()
                .contains(&format!("(did you mean '{want}'?)")),
            "{err}"
        );
    }
}

#[test]
fn canonical_platform_name_keeps_unset_and_rejects_unknown() {
    assert_eq!(canonical_platform_name("").unwrap(), "");
    assert_eq!(canonical_platform_name("   ").unwrap(), "");
    assert_eq!(canonical_platform_name("SIM").unwrap(), "ios-simulator");
    assert_eq!(canonical_platform_name("ipados").unwrap(), "ios");
    assert!(canonical_platform_name("android").is_err());
}

#[test]
fn sdk_platform_names_map_simulators_to_their_platform() {
    for p in ApplePlatform::ALL {
        assert_eq!(
            ApplePlatform::from_sdk_platform_name(p.sdk_platform_name()),
            Some(p)
        );
    }
    assert_eq!(
        ApplePlatform::from_sdk_platform_name("WatchSimulator"),
        Some(ApplePlatform::WatchOs)
    );
    assert_eq!(
        ApplePlatform::from_sdk_platform_name("xrsimulator"),
        Some(ApplePlatform::VisionOs)
    );
    assert_eq!(ApplePlatform::from_sdk_platform_name("driverkit"), None);
    assert_eq!(ApplePlatform::from_sdk_platform_name("ios-simulator"), None);
}

#[test]
fn repo_config_platform_is_canonicalized_and_unknown_fails_the_load_with_the_path() {
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join(".xcloom.json");
    std::fs::write(&path, r#"{"scheme": "App", "platform": "Sim"}"#).unwrap();
    let cfg = XCLoomRepoConfig::load_optional_with_policy(td.path(), true)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.platform, "ios-simulator");

    std::fs::write(&path, r#"{"scheme": "App"}"#).unwrap();
    let cfg = XCLoomRepoConfig::load_optional_with_policy(td.path(), true)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.platform, "");

    std::fs::write(&path, r#"{"scheme": "App", "platform": "ios-simualtor"}"#).unwrap();
    let err = XCLoomRepoConfig::load_optional_with_policy(td.path(), true).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains(&path.display().to_string()), "{msg}");
    assert!(
        msg.contains("unknown platform 'ios-simualtor' (did you mean 'ios-simulator'?)"),
        "{msg}"
    );
}
