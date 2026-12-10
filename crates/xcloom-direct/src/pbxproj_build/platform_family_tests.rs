use super::*;
use PlatformFamily::{Ios, MacOs, VisionOs, WatchOs};

fn settings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// Label, build settings, target name, requester family, declared families.
type Case = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
    Option<PlatformFamily>,
    &'static [PlatformFamily],
);

/// The builtin `PLATFORM_NAME` (the build's platform, injected into every target) decides the
/// requester's family when the target declares none or several, and never a candidate's.
#[test]
fn builtin_platform_name_describes_the_requester_only() {
    let cases: &[Case] = &[
        (
            "SDKROOT wins over the build platform",
            &[("SDKROOT", "watchos"), ("PLATFORM_NAME", "iphoneos")],
            "Ext",
            Some(WatchOs),
            &[WatchOs],
        ),
        (
            "multiplatform target built for macOS",
            &[
                ("SDKROOT", "auto"),
                (
                    "SUPPORTED_PLATFORMS",
                    "iphoneos iphonesimulator macosx xros xrsimulator",
                ),
                ("PLATFORM_NAME", "macosx"),
                ("EFFECTIVE_PLATFORM_NAME", ""),
            ],
            "App",
            Some(MacOs),
            &[Ios, MacOs, VisionOs],
        ),
        (
            "one-family SUPPORTED_PLATFORMS",
            &[
                ("SUPPORTED_PLATFORMS", "iphonesimulator iphoneos"),
                ("PLATFORM_NAME", "macosx"),
            ],
            "Core",
            Some(Ios),
            &[Ios],
        ),
        (
            "nothing declared: the requester is on the build platform, the candidate is unknown",
            &[("PLATFORM_NAME", "iphonesimulator")],
            "Core",
            Some(Ios),
            &[],
        ),
        (
            "nothing declared but a name suffix",
            &[("EFFECTIVE_PLATFORM_NAME", "-iphoneos")],
            "Core-macOS",
            Some(MacOs),
            &[MacOs],
        ),
    ];
    for (label, pairs, name, requester, declared) in cases {
        let s = settings(pairs);
        assert_eq!(
            infer_target_platform_family(&s, name),
            *requester,
            "{label}"
        );
        assert_eq!(declared_platform_families(&s, name), *declared, "{label}");
    }
}
