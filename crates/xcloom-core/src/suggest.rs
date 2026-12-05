//! "Did you mean" suggestions for mistyped names (CLI values, MCP argument names, config keys).

/// The valid name closest to `name`: within a third of its length in edits (at least 2), or one
/// that contains it or is contained in it (`dsym_path` for `dsym`). Ties go to the
/// alphabetically first name so the suggestion is stable.
pub fn closest_name<'a>(name: &str, valid: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let limit = (name.chars().count() / 3).max(2);
    valid
        .into_iter()
        .filter_map(|v| {
            let d = strsim::levenshtein(name, v);
            let related = v.contains(name) || name.contains(v);
            (d <= limit || related).then_some((d, v))
        })
        .min_by_key(|(d, v)| (*d, *v))
        .map(|(_, v)| v)
}

#[cfg(test)]
#[path = "suggest_tests.rs"]
mod tests;
