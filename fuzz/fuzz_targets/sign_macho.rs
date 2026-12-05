//! Ad-hoc signing of an untrusted Mach-O / fat buffer (`xcloom_sign::sign_macho_bytes_with_settings`):
//! parses the existing load commands / `LC_CODE_SIGNATURE` / `__LINKEDIT` and rewrites them.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_sign::{sign_macho_bytes_with_settings, PureSignOptions, SignSettings, SigningMaterial};

fuzz_target!(|data: &[u8]| {
    let mut ents = plist::Dictionary::new();
    ents.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let opts = PureSignOptions {
        identifier: "com.example.fuzz".into(),
        team_id: String::new(),
        entitlements: Some(ents),
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: SigningMaterial::AdHoc,
    };
    let settings = SignSettings { hardened_runtime: true, runtime_version_packed: None };
    let _ = sign_macho_bytes_with_settings(data, &opts, &settings);
});
