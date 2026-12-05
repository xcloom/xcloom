use super::*;

#[test]
fn names_match_all_and_every_name_and_alias_round_trips() {
    assert_eq!(
        ExportMethod::ALL.map(ExportMethod::as_str),
        ExportMethod::NAMES
    );
    let mut seen = std::collections::BTreeSet::new();
    for m in ExportMethod::ALL {
        for name in std::iter::once(m.as_str()).chain(m.aliases().iter().copied()) {
            assert!(seen.insert(name), "{name} is listed for two methods");
            assert_eq!(name.parse::<ExportMethod>(), Ok(m), "{name}");
            let shouted = format!("  {}  ", name.to_ascii_uppercase());
            assert_eq!(shouted.parse::<ExportMethod>(), Ok(m), "{shouted}");
        }
    }
    // The xcodebuild export names parse back to the method that produced them.
    for m in ExportMethod::ALL {
        assert_eq!(m.xcodebuild_method().parse::<ExportMethod>(), Ok(m));
    }
}

/// The audit's case: `--method adhok` used to run the App Store rules without a word.
#[test]
fn unknown_method_is_an_error_with_the_closest_name_never_app_store() {
    for (typo, closest) in [
        ("adhok", Some("ad-hoc")),
        ("ad-hok", Some("ad-hoc")),
        ("developement", Some("development")),
        ("enterprize", Some("enterprise")),
        ("appstore-connect", Some("app-store")),
        ("banana", None),
        ("", None),
    ] {
        let err = typo.parse::<ExportMethod>().unwrap_err();
        assert_eq!(err.suggestion, closest, "{typo}");
    }
    assert_eq!(
        "adhok".parse::<ExportMethod>().unwrap_err().to_string(),
        "unknown distribution method 'adhok' (did you mean 'ad-hoc'?); valid methods: app-store, ad-hoc, development, enterprise"
    );
    assert_eq!(
        " ".parse::<ExportMethod>().unwrap_err().to_string(),
        "distribution method is empty; valid methods: app-store, ad-hoc, development, enterprise"
    );
}
