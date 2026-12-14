//! Shared `serde-saphyr` settings for every YAML reader in `xcloom-sim` and `xcloom-direct`
//! (E2E flows, Maestro flows, XcodeGen `project.yml`, CocoaPods `Podfile.lock`).
//!
//! Untyped values are parsed into [`serde_json::Value`]. Mapping keys are therefore always
//! strings and mappings iterate in sorted key order, not document order.

use serde::de::DeserializeOwned;
use serde_saphyr::{MergeKeyPolicy, NonFiniteFloatPolicy, Options};

/// Options that keep the YAML 1.2 core-schema scalar typing these readers were written against:
///
/// - only `true`/`false` are booleans, so `NO`, `YES`, `yes`, `on`, and `off` stay strings;
/// - `0755` and `1_000` stay strings instead of becoming octal or underscored integers;
/// - `~`, `null`, and an empty value read into a `String` field keep their text;
/// - `.inf` and `.nan` stay their text instead of failing;
/// - `<<` is an ordinary mapping key (no merge-key expansion).
///
/// The default [`serde_saphyr::Budget`] stays on (depth 64, alias and node caps).
pub fn yaml_options() -> Options {
    serde_saphyr::options! {
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        underscored_numbers_as_strings: true,
        null_as_string: true,
        non_finite_float_policy: NonFiniteFloatPolicy::AsString,
        merge_keys: MergeKeyPolicy::AsOrdinary,
    }
}

/// Parse one YAML document with [`yaml_options`].
pub fn from_yaml_str<T: DeserializeOwned>(raw: &str) -> Result<T, serde_saphyr::Error> {
    serde_saphyr::from_str_with_options(raw, yaml_options())
}

#[cfg(test)]
#[path = "yaml_tests.rs"]
mod tests;
