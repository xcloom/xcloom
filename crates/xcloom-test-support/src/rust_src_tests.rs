use super::*;

#[test]
fn strip_cfg_test_items_keeps_code_after_test_items() {
    let src = r##"
const A: &str = "XCLOOM-KEEP-ONE";
#[cfg(test)]
use crate::helper;
#[cfg(test)]
#[path = "x_tests.rs"]
mod tests;
#[cfg(test)]
fn helper() -> String {
    format!("{{ XCLOOM-DROP-ONE {}", '{')
}
#[cfg(test)]
mod inline {
    const R: &str = r#"} XCLOOM-DROP-TWO"#;
    // }
    fn f<'a>(s: &'a str) -> &'a str { s }
}
fn keep() -> &'static str { "XCLOOM-KEEP-TWO" }
"##;
    let out = strip_cfg_test_items(src);
    assert!(
        out.contains("XCLOOM-KEEP-ONE") && out.contains("XCLOOM-KEEP-TWO"),
        "{out}"
    );
    assert!(
        !out.contains("XCLOOM-DROP") && !out.contains("cfg(test)"),
        "{out}"
    );
}

#[test]
fn strip_cfg_test_items_ignores_comments_strings_raw_strings_and_utf8_chars() {
    let src = r###"
// Mentions #[cfg(test)] in a line comment.
/// Doc comment mentioning `#[cfg(test)]` right above production code.
/* outer /* } #[cfg(test)] */ still comment #[cfg(test)] */
fn prod_after_comments<'a>(s: &'a str) -> &'static str {
    let _lit = "#[cfg(test)]";
    let _bytes = b"#[cfg(test)]";
    let _cstr = c"#[cfg(test)]";
    let _raw = r#"#[cfg(test)]"#;
    let _braw = br#"} \"#;
    let _craw = cr#"#[cfg(test)] } \"#;
    let _chars = ('é', '—', '\'', '}');
    let _ = s;
    "XCLOOM-KEEP-COMMENTS"
}
#[cfg(test)]
fn drop_with_utf8_chars_and_braw() {
    let _ = ('é','}');
    let _ = ('—','}');
    let _ = br#"} \"#;
    /* nested /* } */ */
    let _ = "XCLOOM-DROP-UTF8";
}
#[cfg(all(test, target_os = "macos"))]
fn drop_all_test() {
    let _ = "XCLOOM-DROP-ALL";
}
#[cfg(any(target_os = "macos", test))]
fn keep_any_macos_or_test() -> &'static str {
    "XCLOOM-KEEP-ANY"
}
#[cfg(not(test))]
fn keep_not_test() -> &'static str {
    "XCLOOM-KEEP-NOT"
}
#[cfg_attr(test, allow(dead_code))]
fn keep_cfg_attr_test() -> &'static str {
    "XCLOOM-KEEP-CFG-ATTR"
}
"###;
    let out = strip_cfg_test_items(src);
    for keep in [
        "fn prod_after_comments",
        "XCLOOM-KEEP-COMMENTS",
        "fn keep_any_macos_or_test",
        "XCLOOM-KEEP-ANY",
        "fn keep_not_test",
        "XCLOOM-KEEP-NOT",
        "fn keep_cfg_attr_test",
        "XCLOOM-KEEP-CFG-ATTR",
    ] {
        assert!(out.contains(keep), "missing `{keep}` in:\n{out}");
    }
    for drop in [
        "drop_with_utf8_chars_and_braw",
        "XCLOOM-DROP-UTF8",
        "drop_all_test",
        "XCLOOM-DROP-ALL",
    ] {
        assert!(!out.contains(drop), "unexpected `{drop}` in:\n{out}");
    }
}

#[test]
fn strip_cfg_test_items_handles_array_types_params_and_struct_fields() {
    let src = r#"
#[cfg(test)]
fn test_with_fixed_array(tc_domain: &[u8; 32], hdr: Option<[u8; 32]>) -> &'static str {
    let _ = (tc_domain, hdr);
    "XCLOOM-DROP-ARRAY-FN"
}

fn prod_after_array_fn() -> &'static str {
    "XCLOOM-KEEP-AFTER-ARRAY"
}

fn prod_with_cfg_test_param(
    #[cfg(test)] h: Option<&dyn Fn(&str)>,
    x: i32,
) -> &'static str {
    let _ = x;
    "XCLOOM-KEEP-PARAM-BODY"
}

fn prod_with_trailing_cfg_test_param(x: i32, #[cfg(test)] h: Option<()>) -> &'static str {
    let _ = x;
    "XCLOOM-KEEP-TRAILING-PARAM-BODY"
}

fn prod_call_with_cfg_test_arg() -> &'static str {
    let _ = (
        1,
        #[cfg(test)]
        "XCLOOM-DROP-CALL-ARG",
    );
    "XCLOOM-KEEP-CALL-BODY"
}

struct WithTestFields {
    #[cfg(test)]
    field: bool,
    prod_a: &'static str,
    #[cfg(test)]
    pub(crate) on_stage: Option<fn(&str, &str)>,
    prod_b: i32,
    #[cfg(test)]
    last_no_comma: usize
}

fn prod_after_struct() -> &'static str {
    let _s = WithTestFields {
        #[cfg(test)]
        field: true,
        prod_a: "XCLOOM-KEEP-STRUCT-FIELD",
        #[cfg(test)]
        on_stage: None,
        prod_b: 7,
        #[cfg(test)]
        last_no_comma: 0
    };
    "XCLOOM-KEEP-AFTER-STRUCT"
}

#[cfg(test)]
fn generic_fn<T, U>(a: T, b: U) -> (T, U)
where
    T: Copy,
    U: Clone,
{
    let _ = "XCLOOM-DROP-GENERIC";
    (a, b)
}

fn prod_after_generic() -> &'static str {
    "XCLOOM-KEEP-AFTER-GENERIC"
}
"#;
    let out = strip_cfg_test_items(src);
    for keep in [
        "fn prod_after_array_fn",
        "XCLOOM-KEEP-AFTER-ARRAY",
        "fn prod_with_cfg_test_param",
        "x: i32",
        "XCLOOM-KEEP-PARAM-BODY",
        "fn prod_with_trailing_cfg_test_param",
        "XCLOOM-KEEP-TRAILING-PARAM-BODY",
        "XCLOOM-KEEP-CALL-BODY",
        "prod_a: &'static str",
        "prod_b: i32",
        "XCLOOM-KEEP-STRUCT-FIELD",
        "XCLOOM-KEEP-AFTER-STRUCT",
        "fn prod_after_generic",
        "XCLOOM-KEEP-AFTER-GENERIC",
    ] {
        assert!(out.contains(keep), "missing `{keep}` in:\n{out}");
    }
    for drop in [
        "test_with_fixed_array",
        "XCLOOM-DROP-ARRAY-FN",
        "XCLOOM-DROP-CALL-ARG",
        "on_stage",
        "last_no_comma",
        "generic_fn",
        "XCLOOM-DROP-GENERIC",
    ] {
        assert!(!out.contains(drop), "unexpected `{drop}` in:\n{out}");
    }
}
