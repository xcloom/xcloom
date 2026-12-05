//! `.xcconfig` tokenizer / conditional-key parser / `$(VAR)` expander in `xcloom_direct::xcconfig`.
#![no_main]
use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use xcloom_direct::{
    eval_xcconfig_str, expand_xcconfig_value, parse_setting_key, substitute_build_variables,
    wildcard_match, XcconfigContext,
};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let ctx = XcconfigContext::for_ios("Debug", Some("17.0"));
    let mut base = BTreeMap::new();
    base.insert("PRODUCT_NAME".to_string(), "Fuzz".to_string());
    base.insert("SDKROOT".to_string(), "iphoneos".to_string());
    if let Ok(state) = eval_xcconfig_str(s, &ctx, &base) {
        for v in state.values().take(32) {
            let _ = expand_xcconfig_value(v, &state, "$(inherited)");
        }
    }
    let _ = parse_setting_key(s);
    let _ = expand_xcconfig_value(s, &base, "inherited");
    let _ = substitute_build_variables(s, &base);
    let (pat, val) = s.split_once('\n').unwrap_or((s, "iphoneos17.0"));
    let _ = wildcard_match(pat, val, false);
    let _ = wildcard_match(pat, val, true);
});
