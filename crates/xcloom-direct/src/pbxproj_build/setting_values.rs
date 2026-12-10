//! Reading one build setting's value the way Xcode's tools see it.
//!
//! Target settings arrive evaluated (see [`crate::xcconfig::SettingsStack`]), but two things can
//! remain in a value: a literal `$(inherited)` / `${inherited}` (XcodeGen and command-line
//! overrides are merged without a lower level to stand for), and references to names nothing
//! assigns (`$(BUILT_PRODUCTS_DIR)`, a typo). Every reader the engine uses for a setting goes
//! through these functions, so an `$(inherited)` never reaches a tool and an unresolved reference
//! is visible to the caller, which falls back instead of passing it on.

use super::{split_shell_words, substitute_build_variables};
use std::collections::BTreeMap;

/// `$(inherited)` / `${inherited}`.
pub(crate) fn is_inherited(word: &str) -> bool {
    matches!(word.trim(), "$(inherited)" | "${inherited}")
}

/// Names referenced as `$(NAME)`, `${NAME}` or `$(NAME:modifier)` in `s`, outermost first.
pub(crate) fn referenced_vars(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'$' && (b[i + 1] == b'(' || b[i + 1] == b'{') {
            let close = if b[i + 1] == b'(' { b')' } else { b'}' };
            let start = i + 2;
            let mut j = start;
            while j < b.len() && b[j] != close && b[j] != b':' {
                j += 1;
            }
            out.push(s[start..j].to_string());
            i = start;
            continue;
        }
        i += 1;
    }
    out
}

/// Whether `s` still references a setting.
pub(crate) fn has_unresolved(s: &str) -> bool {
    !referenced_vars(s).is_empty()
}

fn unquote(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .trim()
}

/// The words of a list-type setting (`LIBRARY_SEARCH_PATHS`, `MTL_PREPROCESSOR_DEFINITIONS`):
/// `$(inherited)` dropped, each word expanded against `settings`, and a word that is exactly a
/// reference to another list (`$(VENDOR_PATHS)`) spliced in as that list's words. Empty when
/// unset.
pub(crate) fn list(settings: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    settings
        .get(key)
        .map(|raw| list_words(raw, settings, 0))
        .unwrap_or_default()
}

fn list_words(raw: &str, settings: &BTreeMap<String, String>, depth: usize) -> Vec<String> {
    let mut out = Vec::new();
    for word in split_shell_words(raw) {
        let word = word.trim();
        if word.is_empty() || is_inherited(word) {
            continue;
        }
        let whole_ref = referenced_vars(word)
            .first()
            .filter(|n| word == format!("$({n})") || word == format!("${{{n}}}"))
            .and_then(|n| settings.get(n.as_str()));
        match whole_ref {
            Some(value) if depth < 8 && split_shell_words(value).len() > 1 => {
                out.extend(list_words(value, settings, depth + 1));
            }
            _ => {
                let expanded = substitute_build_variables(word, settings);
                let expanded = expanded.trim();
                if !expanded.is_empty() {
                    out.push(expanded.to_string());
                }
            }
        }
    }
    out
}

/// A string-type setting's value: a leading `$(inherited)` dropped, expanded against
/// `settings`, surrounding quotes removed. `None` when unset or empty.
pub(crate) fn scalar(settings: &BTreeMap<String, String>, key: &str) -> Option<String> {
    scalar_or_explicit_empty(settings, key).filter(|v| !v.is_empty())
}

/// Like [`scalar`], except an explicit empty override (`KEY = ""`, `KEY = "   "`, or a macro
/// expanding to empty) returns `Some(String::new())` rather than `None`, while an absent key or a
/// value consisting solely of `$(inherited)` / `${inherited}` tokens returns `None`.
pub(crate) fn scalar_or_explicit_empty(
    settings: &BTreeMap<String, String>,
    key: &str,
) -> Option<String> {
    let raw = settings.get(key)?.trim();
    if raw.is_empty() {
        return Some(String::new());
    }
    let mut rest = raw;
    let mut stripped_inherited = false;
    loop {
        let trimmed = rest.trim();
        if let Some(after) = trimmed
            .strip_prefix("$(inherited)")
            .or_else(|| trimmed.strip_prefix("${inherited}"))
        {
            stripped_inherited = true;
            rest = after;
        } else {
            rest = trimmed;
            break;
        }
    }
    if stripped_inherited && rest.is_empty() {
        return None;
    }
    let expanded = substitute_build_variables(rest, settings);
    Some(unquote(&expanded).to_string())
}

/// A boolean setting: `Some(true)` for `YES` (also `true`, `1`), `Some(false)` for `NO` (also
/// `false`, `0`), `None` when unset or empty. `Err(value)` for anything else (an unresolved
/// reference, `MAYBE`).
pub(crate) fn boolean(
    settings: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<bool>, String> {
    match scalar(settings, key) {
        None => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("YES") || v.eq_ignore_ascii_case("true") || v == "1" => {
            Ok(Some(true))
        }
        Some(v) if v.eq_ignore_ascii_case("NO") || v.eq_ignore_ascii_case("false") || v == "0" => {
            Ok(Some(false))
        }
        Some(v) => Err(v),
    }
}

/// [`boolean`] as `Option`, with an invalid value read as unset. Only for settings whose invalid
/// values preflight already rejects (each owner's `issues`).
pub(crate) fn boolean_opt(settings: &BTreeMap<String, String>, key: &str) -> Option<bool> {
    boolean(settings, key).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn inherited_is_dropped_and_references_expand() {
        let m = s(&[
            (
                "PATHS",
                "$(inherited) \"$(SRCROOT)/My Lib\" ${inherited} $(VENDOR) Other",
            ),
            ("SRCROOT", "/P"),
            ("VENDOR", "/V/a /V/b"),
            ("FLAG", "${inherited} \"YES\""),
            ("MODE", "$(inherited)"),
            ("BAD", "$(NOPE)"),
        ]);
        assert_eq!(list(&m, "PATHS"), ["/P/My Lib", "/V/a", "/V/b", "Other"]);
        assert_eq!(scalar(&m, "FLAG").as_deref(), Some("YES"));
        assert_eq!(boolean(&m, "FLAG"), Ok(Some(true)));
        assert_eq!(scalar(&m, "MODE"), None);
        assert_eq!(boolean(&m, "BAD"), Err("$(NOPE)".to_string()));
        assert!(list(&m, "UNSET").is_empty());
        assert_eq!(referenced_vars("$(A)/x/${B}/$(C:lower)"), ["A", "B", "C"]);
        assert!(!has_unresolved("/plain/path"));
    }
}
