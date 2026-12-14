use super::{EnvGuard, CLOUD_CONFIG_PATH_VARS, CLOUD_ENV_VARS};
use std::ffi::OsString;

#[test]
fn drop_restores_the_first_saved_value_of_each_variable() {
    const SET: &str = "XCLOOM_TEST_SUPPORT_ENV_GUARD_SET";
    const UNSET: &str = "XCLOOM_TEST_SUPPORT_ENV_GUARD_UNSET";
    {
        let mut outer = EnvGuard::new();
        outer.set(SET, "before").remove(UNSET);
        drop(outer);
    }
    assert!(std::env::var_os(SET).is_none());

    let mut base = EnvGuard::new();
    base.set(SET, "before");
    drop(base);
    assert!(
        std::env::var_os(SET).is_none(),
        "first guard restores the unset state"
    );

    let mut env = EnvGuard::cleared(&[SET]);
    env.set(SET, "one")
        .set(SET, "two")
        .apply(&[(UNSET, Some("x")), (UNSET, None)]);
    assert_eq!(std::env::var(SET).as_deref(), Ok("two"));
    assert!(std::env::var_os(UNSET).is_none());
    drop(env);
    assert!(std::env::var_os(SET).is_none());
    assert!(std::env::var_os(UNSET).is_none());
}

#[test]
fn isolate_cloud_hides_host_credentials_and_drop_restores_what_the_host_had() {
    let dir = std::env::temp_dir().join("xcloom-test-support-isolated-cloud");
    let mut env = EnvGuard::new();
    // Taken under the lock, before any change: whatever this machine has set (a real
    // XCLOOM_TOKEN included) must come back unchanged.
    let touched: Vec<&str> = CLOUD_ENV_VARS
        .iter()
        .chain(CLOUD_CONFIG_PATH_VARS)
        .copied()
        .chain(["HOME"])
        .collect();
    let host: Vec<(&str, Option<OsString>)> = touched
        .iter()
        .map(|key| (*key, std::env::var_os(key)))
        .collect();

    // A logged-in host, whatever this machine looks like.
    for key in CLOUD_ENV_VARS {
        env.set(key, "from-host");
    }
    env.set("XCLOOM_CLOUD_CONFIG", "/host/.xcloom/cloud.json");
    env.isolate_cloud(&dir);
    for key in CLOUD_ENV_VARS {
        assert!(std::env::var_os(key).is_none(), "{key} still set");
    }
    for (key, want) in [
        ("XCLOOM_CLOUD_CONFIG", dir.join("cloud.json")),
        ("XCLOOM_CONFIG", dir.join("config/xcloom/config.json")),
        ("XCLOOM_CONFIG_DIR", dir.join("config/xcloom")),
        ("XDG_CONFIG_HOME", dir.join("config")),
    ] {
        assert_eq!(std::env::var_os(key), Some(want.into_os_string()), "{key}");
    }
    let host_home = &host.iter().find(|(key, _)| *key == "HOME").unwrap().1;
    assert_eq!(&std::env::var_os("HOME"), host_home, "HOME must not move");

    drop(env);
    for (key, value) in &host {
        assert_eq!(&std::env::var_os(key), value, "{key} not restored");
    }
}
