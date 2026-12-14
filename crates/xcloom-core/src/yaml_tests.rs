use super::*;
use proptest::prelude::*;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn value_of(scalar: &str) -> Value {
    let doc: Value = from_yaml_str(&format!("k: {scalar}\n")).unwrap();
    doc["k"].clone()
}

/// Expected values recorded from serde_yaml 0.9.34 on the same inputs before the switch.
#[test]
fn untyped_scalars_keep_serde_yaml_0_9_typing() {
    let cases: &[(&str, Value)] = &[
        ("NO", json!("NO")),
        ("YES", json!("YES")),
        ("yes", json!("yes")),
        ("no", json!("no")),
        ("on", json!("on")),
        ("off", json!("off")),
        ("y", json!("y")),
        ("true", json!(true)),
        ("False", json!(false)),
        ("0755", json!("0755")),
        ("-007", json!("-007")),
        ("1_000", json!("1_000")),
        ("0x1F", json!(31)),
        ("6", json!(6)),
        ("5.0", json!(5.0)),
        ("15.10", json!(15.1)),
        ("17.0.1", json!("17.0.1")),
        ("1e3", json!(1000.0)),
        ("~", Value::Null),
        ("null", Value::Null),
        ("", Value::Null),
        ("\"5.0\"", json!("5.0")),
        ("'15.10'", json!("15.10")),
        ("\"NO\"", json!("NO")),
        ("$(inherited)", json!("$(inherited)")),
        ("-ObjC", json!("-ObjC")),
        ("2026-11-30", json!("2026-11-30")),
        ("[\"$(inherited)\", -lz]", json!(["$(inherited)", "-lz"])),
    ];
    for (scalar, expected) in cases {
        assert_eq!(&value_of(scalar), expected, "scalar `{scalar}`");
    }
    assert_eq!(value_of(".inf"), json!(".inf"));
    assert_eq!(value_of(".nan"), json!(".nan"));
}

#[derive(Debug, Deserialize)]
struct Fields {
    a: String,
    b: String,
    c: String,
    d: String,
    e: Option<String>,
}

#[test]
fn string_fields_keep_null_like_and_numeric_text() {
    let f: Fields = from_yaml_str("a: ~\nb: \nc: 5.0\nd: NO\ne: ~\n").unwrap();
    assert_eq!(
        (f.a.as_str(), f.b.as_str(), f.c.as_str(), f.d.as_str()),
        ("~", "", "5.0", "NO")
    );
    assert_eq!(f.e, None);
    let m: BTreeMap<String, String> = from_yaml_str("v: 0755\nw: 15.10\nx: yes\n").unwrap();
    assert_eq!(m["v"], "0755");
    assert_eq!(m["w"], "15.10");
    assert_eq!(m["x"], "yes");
}

#[test]
fn merge_keys_stay_ordinary_and_duplicates_fail() {
    let v: Value = from_yaml_str("base: &b {X: 1}\nt:\n  <<: *b\n  Z: 3\n").unwrap();
    assert_eq!(v["t"], json!({"<<": {"X": 1}, "Z": 3}));
    assert!(from_yaml_str::<Value>("k: 1\nk: 2\n").is_err());
}

#[test]
fn default_budget_rejects_deep_nesting_and_alias_bombs() {
    let deep = format!("k: {}x{}\n", "[".repeat(70), "]".repeat(70));
    let err = from_yaml_str::<Value>(&deep).unwrap_err().to_string();
    assert!(err.contains("budget breached"), "{err}");

    let mut lol = String::from("a0: &a0 [l, l, l, l, l, l, l, l, l]\n");
    for i in 1..10 {
        let p = i - 1;
        lol.push_str(&format!(
            "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"
        ));
    }
    let err = from_yaml_str::<Value>(&lol).unwrap_err().to_string();
    assert!(err.contains("budget breached"), "{err}");
}

#[derive(serde::Serialize)]
struct Wrap<'a> {
    text: &'a str,
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Writers emit strings with serde-saphyr; every string must read back unchanged,
    /// including spellings that look like booleans, numbers, or nulls.
    #[test]
    fn prop_serialized_strings_read_back_unchanged(
        text in prop_oneof![
            proptest::sample::select(vec![
                "", "~", "null", "NO", "yes", "on", "true", "0755", "1_000", "5.0",
                ".inf", "- x", "#c", "a: b", " lead", "trail ", "\t", "'q'", "\"q\"",
            ]).prop_map(str::to_string),
            "\\PC{0,40}",
        ]
    ) {
        let yaml = serde_saphyr::to_string(&Wrap { text: &text }).unwrap();
        let back: BTreeMap<String, String> = from_yaml_str(&yaml).unwrap();
        prop_assert_eq!(&back["text"], &text, "yaml: {}", yaml);
    }
}
