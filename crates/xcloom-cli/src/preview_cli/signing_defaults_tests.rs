use super::*;

const TEAM: &str = "TEAM123456";
const DEV: &str = "com.acme.nova.dev";
const CERT: &str = "aa";
const NOW: i64 = 1_800_000_000;

fn prof(
    name: &str,
    bundle: &str,
    f: impl FnOnce(&mut ProvisioningProfileMeta),
) -> DiscoveredProfile {
    let mut meta = ProvisioningProfileMeta {
        raw_bytes: Vec::new(),
        uuid: name.into(),
        name: name.into(),
        team_id: TEAM.into(),
        app_id_prefix: TEAM.into(),
        app_id_pattern: format!("{TEAM}.{bundle}"),
        bundle_id_pattern: bundle.into(),
        creation_unix: None,
        expiration_unix: NOW + 86_400,
        cert_sha256s: vec![CERT.into()],
        provisioned_udids: vec!["udid-a".into()],
        provisions_all_devices: false,
        profile_channel: ProfileChannel::Development,
        entitlements: Default::default(),
    };
    f(&mut meta);
    DiscoveredProfile {
        path: PathBuf::from(format!("/p/{name}.mobileprovision")),
        meta,
    }
}

fn names(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .collect()
}

fn criteria<'a>(root: &'a Path, preferred: &'a [String]) -> ExtensionPoolCriteria<'a> {
    ExtensionPoolCriteria {
        root_profile: root,
        team_id: TEAM,
        channel: ProfileChannel::Development,
        cert_sha256: Some(CERT),
        dev_bundle_id: DEV,
        required_udid: None,
        preferred_udids: preferred,
        now_unix: NOW,
    }
}

#[test]
fn the_pool_keeps_only_profiles_a_nested_bundle_may_use() {
    let root = prof("root", DEV, |_| {});
    let profiles = vec![
        root.clone(),
        prof("widget", "com.acme.nova.dev.widget", |_| {}),
        prof("watch", "com.acme.nova.dev.watch*", |_| {}),
        prof("wild", "com.acme.*", |_| {}),
        prof("star", "*", |_| {}),
        prof("prod-widget", "com.acme.nova.widget", |_| {}),
        prof("other-app", "com.other.app.widget", |_| {}),
        prof("other-team", "com.acme.nova.dev.share", |m| {
            m.team_id = "TEAM999999".into()
        }),
        prof("adhoc", "com.acme.nova.dev.share", |m| {
            m.profile_channel = ProfileChannel::AdHoc
        }),
        prof("expired", "com.acme.nova.dev.share", |m| {
            m.expiration_unix = NOW - 1
        }),
        prof("other-cert", "com.acme.nova.dev.share", |m| {
            m.cert_sha256s = vec!["bb".into()]
        }),
        prof("root-like", "com.acme.nova.devx.widget", |_| {}),
    ];
    let pool = extension_profile_pool(&profiles, &criteria(&root.path, &[]));
    assert_eq!(names(&pool), ["star", "watch", "widget", "wild"]);

    // Ad hoc material has no certificate to match; the other rules still apply.
    let no_cert = ExtensionPoolCriteria {
        cert_sha256: None,
        ..criteria(&root.path, &[])
    };
    assert_eq!(
        names(&extension_profile_pool(&profiles, &no_cert)),
        ["other-cert", "star", "watch", "widget", "wild"]
    );
    // An AdHoc main profile takes AdHoc nested profiles only.
    let adhoc = ExtensionPoolCriteria {
        channel: ProfileChannel::AdHoc,
        ..criteria(&root.path, &[])
    };
    assert_eq!(names(&extension_profile_pool(&profiles, &adhoc)), ["adhoc"]);
}

#[test]
fn device_udid_is_required_and_connected_iphones_are_preferred() {
    let root = prof("root", DEV, |_| {});
    let profiles = vec![
        prof("widget-a", "com.acme.nova.dev.widget", |_| {}),
        prof("widget-b", "com.acme.nova.dev.widget", |m| {
            m.provisioned_udids = vec!["udid-b".into()];
        }),
        prof("share-a", "com.acme.nova.dev.share", |_| {}),
    ];
    // `--device-udid` is a hard rule.
    let required = ExtensionPoolCriteria {
        required_udid: Some("udid-b"),
        ..criteria(&root.path, &[])
    };
    assert_eq!(
        names(&extension_profile_pool(&profiles, &required)),
        ["widget-b"]
    );
    // A connected iPhone narrows each App ID to the profiles that cover it, and leaves App IDs
    // with no such profile alone.
    let connected = ["udid-b".to_string()];
    assert_eq!(
        names(&extension_profile_pool(
            &profiles,
            &criteria(&root.path, &connected)
        )),
        ["share-a", "widget-b"]
    );
    let none_cover = ["udid-z".to_string()];
    assert_eq!(
        names(&extension_profile_pool(
            &profiles,
            &criteria(&root.path, &none_cover)
        )),
        ["share-a", "widget-a", "widget-b"]
    );
}

#[test]
fn only_online_paired_devices_count_as_connected() {
    let dev = |udid: &str, transport: &str, pairing: &str| xcloom_sim::PhysicalDevice {
        udid: udid.into(),
        coredevice_id: String::new(),
        name: String::new(),
        model: String::new(),
        os_version: String::new(),
        transport: transport.into(),
        pairing_state: pairing.into(),
    };
    let devs = [
        dev("u1", "wired", "paired"),
        dev("u2", "", "paired"),
        dev("u3", "localNetwork", "unknown"),
        dev("u1", "wired", "paired"),
        dev("", "wired", "paired"),
        dev("u4", "unavailable", "paired"),
        dev("u5", "connected", "paired"),
        dev("u6", "wired", "unpaired"),
        dev("u7", "unknown", "paired"),
        dev("u8", "disconnecting", "paired"),
    ];
    assert_eq!(connected_udids_of(&devs), ["u1", "u3", "u5"]);
    assert!(
        connected_device_udids().is_empty(),
        "never probed inside cargo test"
    );
}

#[test]
fn the_device_probe_runs_only_when_something_would_use_it() {
    // (--device-udid, --profile, --extension-profile, nested bundles) -> probe
    let table = [
        ((false, false, false, false), true),
        ((false, false, true, true), true),
        ((false, true, false, true), true),
        ((false, true, false, false), false),
        ((false, true, true, true), false),
        ((true, false, false, true), false),
        ((true, true, true, true), false),
    ];
    for ((udid, profile, ext, nested), want) in table {
        assert_eq!(
            should_probe_connected_devices(udid, profile, ext, nested),
            want,
            "{udid} {profile} {ext} {nested}"
        );
    }
    assert!(CONNECTED_PROBE_TIMEOUT.as_secs() >= 3 && CONNECTED_PROBE_TIMEOUT.as_secs() <= 5);
}
