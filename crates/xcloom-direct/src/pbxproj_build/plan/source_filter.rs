//! `EXCLUDED_SOURCE_FILE_NAMES` / `INCLUDED_SOURCE_FILE_NAMES`: which files of a target's build
//! phases take part in the build.
//!
//! Xcode drops a file when one of the excluded patterns matches it, unless one of the included
//! patterns matches it too (an included pattern alone excludes nothing). Patterns are fnmatch(3)
//! patterns without `FNM_PATHNAME`, so `*` also crosses `/`; each is tried against the file's
//! absolute path and against every trailing path-component suffix (including its file name),
//! covering `Mock*.swift`, `*/Fixtures/*`, and project-relative multi-segment paths such as
//! `SignalTests/Assets/input_video.mp4`.
//!
//! Build-setting macros are expanded against the target's resolved settings map. Plain custom
//! user-defined macros (`$(IDENT)` / `${IDENT}`) that are genuinely absent from target settings,
//! Xcode's recorded built-in settings/prefixes, and the host environment expand to `""` (matching
//! Xcode's build-setting evaluation). Unmodeled Xcode built-ins, modifiers over unset macros,
//! unknown modifiers, malformed/unbalanced syntax, cycles, env-defined variables, and unevaluated
//! conditional keys fail closed.

use super::xcode_builtins::is_reserved_xcode_setting;
use super::{PbxResourceItem, ResolvedPbxTarget};
use crate::pbxproj_build::{setting_values, split_shell_words, substitute_build_variables};
use crate::unsupported::UnsupportedInput;
use crate::xcconfig::{apply_setting_modifier, reference_end, split_top_level_colons};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The two settings compiled into glob sets.
#[derive(Debug, Clone)]
pub struct SourceFileFilter {
    excluded: GlobSet,
    included: GlobSet,
}

const MAX_LIST_EXPAND_DEPTH: usize = 8;

fn is_plain_setting_ident(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// If `word` is exactly a plain `$(IDENT)` or `${IDENT}` reference (no modifiers, balanced),
/// return `Some(IDENT)`.
fn whole_plain_ref(word: &str) -> Option<&str> {
    if reference_end(word, 0) != Some(word.len().checked_sub(1)?) {
        return None;
    }
    let inner = &word[2..word.len() - 1];
    is_plain_setting_ident(inner).then_some(inner)
}

/// Validate every `$(...)` / `${...}` reference in `raw` BEFORE running
/// `substitute_build_variables`:
/// - Reject unbalanced `$(` / `${`, empty `$()` / `${}`, and unknown modifiers (`$(VAR:bogus)`).
/// - Reject any base variable absent from `settings` that is a reserved Xcode built-in or set in
///   the host environment — EVEN when `:default=...` is attached (so `:default=` can never mask an
///   unmodeled Xcode built-in or an ambient env override).
fn validate_macro_refs_before_subst<'a, F>(
    raw: &str,
    orig_word: &str,
    settings: &'a BTreeMap<String, String>,
    env_is_set: &F,
    active: &mut Vec<&'a str>,
    depth: usize,
) -> Result<(), String>
where
    F: Fn(&str) -> bool,
{
    let b = raw.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'$' && matches!(b[i + 1], b'(' | b'{') {
            let Some(end) = reference_end(raw, i) else {
                return Err(orig_word.to_string());
            };
            let inner = &raw[i + 2..end];
            if inner.trim().is_empty() {
                return Err(orig_word.to_string());
            }
            let parts = split_top_level_colons(inner);
            let raw_base = parts[0].trim();
            if raw_base.is_empty() {
                return Err(orig_word.to_string());
            }
            validate_macro_refs_before_subst(
                raw_base, orig_word, settings, env_is_set, active, depth,
            )?;

            for m in &parts[1..] {
                let m_trimmed = m.trim();
                if let Some(dflt) = m_trimmed.strip_prefix("default=") {
                    validate_macro_refs_before_subst(
                        dflt, orig_word, settings, env_is_set, active, depth,
                    )?;
                    continue;
                }
                if m_trimmed.contains("$(")
                    || m_trimmed.contains("${")
                    || apply_setting_modifier("", m_trimmed).is_none()
                {
                    return Err(orig_word.to_string());
                }
            }

            let resolved_base = if raw_base.contains("$(") || raw_base.contains("${") {
                substitute_build_variables(raw_base, settings)
            } else {
                raw_base.to_string()
            };
            let base = resolved_base.trim();
            if is_plain_setting_ident(base) && !base.eq_ignore_ascii_case("inherited") {
                if let Some((key, val)) = settings.get_key_value(base) {
                    if val.contains("$(") || val.contains("${") {
                        if depth >= MAX_LIST_EXPAND_DEPTH || active.contains(&key.as_str()) {
                            return Err(orig_word.to_string());
                        }
                        active.push(key.as_str());
                        let res = validate_macro_refs_before_subst(
                            val,
                            orig_word,
                            settings,
                            env_is_set,
                            active,
                            depth + 1,
                        );
                        active.pop();
                        res?;
                    }
                } else if is_reserved_xcode_setting(base) || env_is_set(base) {
                    return Err(orig_word.to_string());
                }
            }

            i = end + 1;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Replace every remaining plain `$(IDENT)` / `${IDENT}` reference with `""` when `IDENT` is
/// genuinely unset across target settings, Xcode's built-in settings/prefixes, and the host
/// environment. Any malformed syntax, modifier expression on an unset variable (`$(UNSET:lower)`),
/// nested unresolved reference (`$($(OUTER))`), reserved Xcode built-in, or env-defined variable
/// fails closed with `Err(orig_word)`.
fn expand_unset_plain_refs<F>(
    substituted: &str,
    orig_word: &str,
    env_is_set: &F,
) -> Result<String, String>
where
    F: Fn(&str) -> bool,
{
    let b = substituted.as_bytes();
    let mut out = String::with_capacity(substituted.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && i + 1 < b.len() && matches!(b[i + 1], b'(' | b'{') {
            let Some(end) = reference_end(substituted, i) else {
                return Err(orig_word.to_string());
            };
            let inner = &substituted[i + 2..end];
            if !is_plain_setting_ident(inner)
                || is_reserved_xcode_setting(inner)
                || env_is_set(inner)
            {
                return Err(orig_word.to_string());
            }
            i = end + 1;
            continue;
        }
        let ch = substituted[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn expand_pattern_list<'a, F>(
    raw: &str,
    settings: &'a BTreeMap<String, String>,
    env_is_set: &F,
    active: &mut Vec<&'a str>,
    depth: usize,
) -> Result<Vec<String>, String>
where
    F: Fn(&str) -> bool,
{
    let mut out = Vec::new();
    for word in split_shell_words(raw) {
        let word = word.trim();
        if word.is_empty() || setting_values::is_inherited(word) {
            continue;
        }
        if let Some(name) = whole_plain_ref(word) {
            if let Some((key, value)) = settings.get_key_value(name) {
                if depth >= MAX_LIST_EXPAND_DEPTH || active.contains(&key.as_str()) {
                    return Err(word.to_string());
                }
                active.push(key.as_str());
                let nested = expand_pattern_list(value, settings, env_is_set, active, depth + 1);
                active.pop();
                out.extend(nested?);
            } else if is_reserved_xcode_setting(name) || env_is_set(name) {
                return Err(word.to_string());
            }
            // Genuinely unset custom plain `$(IDENT)` / `${IDENT}` expands to `""`.
            continue;
        }
        validate_macro_refs_before_subst(word, word, settings, env_is_set, active, depth)?;
        let substituted = substitute_build_variables(word, settings);
        let expanded = expand_unset_plain_refs(&substituted, word, env_is_set)?;
        let expanded = expanded.trim();
        if !expanded.is_empty() {
            out.push(expanded.to_string());
        }
    }
    Ok(out)
}

fn patterns<F>(
    settings: &BTreeMap<String, String>,
    key: &str,
    env_is_set: &F,
) -> Result<Vec<String>, String>
where
    F: Fn(&str) -> bool,
{
    let Some(raw) = settings.get(key) else {
        return Ok(Vec::new());
    };
    let mut active = Vec::new();
    expand_pattern_list(raw, settings, env_is_set, &mut active, 0)
}

fn glob_set(pats: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in pats {
        let g = GlobBuilder::new(p)
            .literal_separator(false)
            .backslash_escape(true)
            .build()
            .map_err(|_| p.clone())?;
        b.add(g);
    }
    b.build().map_err(|e| e.to_string())
}

impl SourceFileFilter {
    /// `Ok(None)` when nothing is excluded. `Err(pattern)` for a pattern that is not a valid
    /// glob, carries unsupported/malformed macro syntax, or references an unmodeled Xcode
    /// built-in or ambient host env variable; the target then falls back (see `eligibility`).
    pub fn from_settings(settings: &BTreeMap<String, String>) -> Result<Option<Self>, String> {
        Self::from_settings_with_env(settings, |name| std::env::var_os(name).is_some())
    }

    /// Pure env-free constructor for cached `PbxProject` plan construction: never inspects host
    /// `std::env`, so cached project plans remain a pure function of hashed project inputs.
    /// Preflight (`from_settings` / `from_settings_strict_no_env`) still enforces ambient env
    /// fail-closed checks on every build.
    pub fn from_settings_pure(settings: &BTreeMap<String, String>) -> Result<Option<Self>, String> {
        Self::from_settings_with_env(settings, |_| false)
    }

    /// Strict fail-closed constructor for `--untrusted-pr` preflight: rejects any unset macro
    /// reference WITHOUT probing `std::env::var_os`, preventing host environment disclosure.
    pub fn from_settings_strict_no_env(
        settings: &BTreeMap<String, String>,
    ) -> Result<Option<Self>, String> {
        Self::from_settings_with_env(settings, |_| true)
    }

    /// Pure core of [`Self::from_settings`] with injectable environment presence lookup.
    pub(crate) fn from_settings_with_env<F>(
        settings: &BTreeMap<String, String>,
        env_is_set: F,
    ) -> Result<Option<Self>, String>
    where
        F: Fn(&str) -> bool,
    {
        if let Some(cond_key) = settings.keys().find(|k| {
            k.strip_prefix("EXCLUDED_SOURCE_FILE_NAMES")
                .or_else(|| k.strip_prefix("INCLUDED_SOURCE_FILE_NAMES"))
                .is_some_and(|rest| rest.starts_with('['))
        }) {
            return Err(cond_key.clone());
        }
        let excluded = patterns(settings, "EXCLUDED_SOURCE_FILE_NAMES", &env_is_set)?;
        let included = patterns(settings, "INCLUDED_SOURCE_FILE_NAMES", &env_is_set)?;
        if excluded.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            excluded: glob_set(&excluded)?,
            included: glob_set(&included)?,
        }))
    }

    fn matches(set: &GlobSet, path: &Path) -> bool {
        if set.is_match(path) {
            return true;
        }
        // Match trailing path-component suffixes (including basename) so relative multi-segment
        // patterns like `SignalTests/Assets/input_video.mp4` match `/Repo/SignalTests/Assets/...`,
        // mirroring Xcode's EXCLUDED/INCLUDED_SOURCE_FILE_NAMES behavior.
        if let Some(s) = path.to_str() {
            for (idx, b) in s.bytes().enumerate() {
                if b == b'/' && idx + 1 < s.len() && set.is_match(Path::new(&s[idx + 1..])) {
                    return true;
                }
            }
            return false;
        }
        path.file_name().is_some_and(|n| set.is_match(Path::new(n)))
    }

    /// Whether `path` stays in the build.
    pub fn keeps(&self, path: &Path) -> bool {
        !Self::matches(&self.excluded, path) || Self::matches(&self.included, path)
    }
}

fn retain_paths(list: &mut Vec<PathBuf>, f: &SourceFileFilter) {
    list.retain(|p| f.keeps(p));
}

impl ResolvedPbxTarget {
    /// Drop the files `EXCLUDED_SOURCE_FILE_NAMES` / `INCLUDED_SOURCE_FILE_NAMES` take out of
    /// every build phase (sources, headers, resources, the files compiled into resources, Copy
    /// Files items and build-rule inputs), and the unsupported inputs `unsupported` records for
    /// those files. Planning already leaves excluded files out (`TargetFiles`); this also covers
    /// settings that arrive after planning (an XcodeGen command-line override). Uses the env-free
    /// filter so cached plans remain pure; preflight gates ambient env overrides separately.
    /// Leaves the target unchanged when a pattern is invalid.
    pub fn apply_source_file_name_filters(&mut self, unsupported: &mut Vec<UnsupportedInput>) {
        let Ok(Some(f)) = SourceFileFilter::from_settings_pure(&self.build_settings) else {
            return;
        };
        unsupported.retain(|u| {
            u.target.as_deref() != Some(self.name.as_str())
                || u.path.as_deref().is_none_or(|p| f.keeps(p))
        });
        self.copy_files.retain(|c| f.keeps(&c.src));
        self.sources.retain(|s| f.keeps(&s.path));
        self.resources.retain(|r| match r {
            PbxResourceItem::XcStrings(p)
            | PbxResourceItem::XcAssets(p)
            | PbxResourceItem::BundleFile(p)
            | PbxResourceItem::LocalizedFile { path: p, .. } => f.keeps(p),
        });
        for list in [
            &mut self.public_headers,
            &mut self.private_headers,
            &mut self.project_headers,
            &mut self.interface_builder_files,
            &mut self.metal_sources,
            &mut self.icon_bundles,
            &mut self.core_data_models,
            &mut self.core_data_mapping_models,
            &mut self.intent_definitions,
            &mut self.ml_models,
            &mut self.scn_assets,
            &mut self.sprite_atlases,
            &mut self.extra_build_rule_inputs,
        ] {
            retain_paths(list, &f);
        }
    }
}

#[cfg(test)]
#[path = "source_filter_tests.rs"]
mod tests;
