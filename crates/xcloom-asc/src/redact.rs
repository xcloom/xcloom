pub(crate) use xcloom_core::redact::{
    redact_jwt_tokens as redact_tokens, redact_url_query_and_fragment as redact_url,
    redact_url_query_values as redact_query_values,
};

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push_str("...");
        t
    }
}
