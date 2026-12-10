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
mod tests {
    use super::*;

    fn s(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn excluded_patterns_drop_files_and_included_patterns_bring_them_back() {
        let f = SourceFileFilter::from_settings(&s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES",
                "$(inherited) Mock*.swift \"*/Fixtures/*\" *.$(SKIP_EXT)",
            ),
            ("INCLUDED_SOURCE_FILE_NAMES", "MockClock.swift"),
            ("SKIP_EXT", "md"),
        ]))
        .unwrap()
        .unwrap();
        for (path, kept) in [
            ("/P/App/MockNetwork.swift", false),
            ("/P/App/MockClock.swift", true),
            ("/P/App/Real.swift", true),
            ("/P/App/Fixtures/data.json", false),
            ("/P/App/Notes.md", false),
            ("/P/App/Fixtures.swift", true),
        ] {
            assert_eq!(f.keeps(Path::new(path)), kept, "{path}");
        }
        // Included alone excludes nothing.
        assert!(SourceFileFilter::from_settings(&s(&[(
            "INCLUDED_SOURCE_FILE_NAMES",
            "Only.swift"
        )]))
        .unwrap()
        .is_none());
        assert_eq!(
            SourceFileFilter::from_settings(&s(&[("EXCLUDED_SOURCE_FILE_NAMES", "a[")]))
                .unwrap_err(),
            "a["
        );
    }

    #[test]
    fn unset_plain_macro_expands_to_empty_matching_xcode() {
        let no_env = |_: &str| false;

        // Signal-iOS shape: excluded relative path drops the file while unset INCLUDED macro -> "".
        let f = SourceFileFilter::from_settings_with_env(
            &s(&[
                (
                    "EXCLUDED_SOURCE_FILE_NAMES",
                    "SignalTests/Assets/input_video.mp4",
                ),
                ("INCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)"),
            ]),
            no_env,
        )
        .unwrap()
        .unwrap();
        assert!(!f.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));
        assert!(f.keeps(Path::new("/Repo/SignalTests/Other.swift")));

        // Unset EXCLUDED macro alone produces no filter (Ok(None)).
        assert!(SourceFileFilter::from_settings_with_env(
            &s(&[("EXCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)")]),
            no_env,
        )
        .unwrap()
        .is_none());
        assert!(SourceFileFilter::from_settings_with_env(
            &s(&[("EXCLUDED_SOURCE_FILE_NAMES", "${MAYBE_INPUT_VIDEO_PATH}")]),
            no_env,
        )
        .unwrap()
        .is_none());

        // Mixed list with unset var in the middle drops the empty token and keeps siblings.
        let mixed = SourceFileFilter::from_settings_with_env(
            &s(&[(
                "EXCLUDED_SOURCE_FILE_NAMES",
                "Foo.swift $(UNSET_VAR) Bar.swift",
            )]),
            no_env,
        )
        .unwrap()
        .unwrap();
        assert!(!mixed.keeps(Path::new("/P/Foo.swift")));
        assert!(!mixed.keeps(Path::new("/P/Bar.swift")));
        assert!(mixed.keeps(Path::new("/P/Keep.swift")));

        // Partial inline unset var collapses to empty inside the pattern (`prefix__suffix.swift`).
        let partial = SourceFileFilter::from_settings_with_env(
            &s(&[(
                "EXCLUDED_SOURCE_FILE_NAMES",
                "prefix_$(UNSET_VAR)_suffix.swift",
            )]),
            no_env,
        )
        .unwrap()
        .unwrap();
        assert!(!partial.keeps(Path::new("/P/prefix__suffix.swift")));
        assert!(partial.keeps(Path::new("/P/prefix_x_suffix.swift")));
    }

    #[test]
    fn defined_var_multi_pattern_nested_and_default_modifier_expand() {
        let no_env = |_: &str| false;

        // Defined single pattern re-includes the Signal-iOS test video.
        let reincluded = SourceFileFilter::from_settings_with_env(
            &s(&[
                (
                    "EXCLUDED_SOURCE_FILE_NAMES",
                    "SignalTests/Assets/input_video.mp4",
                ),
                ("INCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)"),
                (
                    "MAYBE_INPUT_VIDEO_PATH",
                    "SignalTests/Assets/input_video.mp4",
                ),
            ]),
            no_env,
        )
        .unwrap()
        .unwrap();
        assert!(reincluded.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));

        // Defined var holding multiple whitespace-separated patterns.
        let multi = SourceFileFilter::from_settings_with_env(
            &s(&[
                ("EXCLUDED_SOURCE_FILE_NAMES", "$(MAYBE_INPUT_VIDEO_PATH)"),
                (
                    "MAYBE_INPUT_VIDEO_PATH",
                    "Video1.mp4 \"My Video2.mp4\" $(STILL_UNSET)",
                ),
            ]),
            no_env,
        )
        .unwrap()
        .unwrap();
        assert!(!multi.keeps(Path::new("/P/Video1.mp4")));
        assert!(!multi.keeps(Path::new("/P/My Video2.mp4")));
        assert!(multi.keeps(Path::new("/P/Other.mp4")));

        // Multi-hop nested variable expansion + indirect $($(PTR)) + :default= + :lower on defined var.
        let nested = SourceFileFilter::from_settings_with_env(
            &s(&[
                (
                    "EXCLUDED_SOURCE_FILE_NAMES",
                    "$(OUTER_LIST) $($(PTR_VAR)) $(UNSET_DEF:default=Fallback.swift) $(MIXED_CASE:lower)",
                ),
                ("OUTER_LIST", "$(INNER_LIST)"),
                ("INNER_LIST", "One.swift Two.swift"),
                ("PTR_VAR", "TARGET_FILE"),
                ("TARGET_FILE", "Indirect.swift"),
                ("MIXED_CASE", "LowerMe.Swift"),
            ]),
            no_env,
        )
        .unwrap()
        .unwrap();
        for dropped in [
            "/P/One.swift",
            "/P/Two.swift",
            "/P/Indirect.swift",
            "/P/Fallback.swift",
            "/P/lowerme.swift",
        ] {
            assert!(
                !nested.keeps(Path::new(dropped)),
                "expected drop: {dropped}"
            );
        }
        assert!(nested.keeps(Path::new("/P/Keep.swift")));
    }

    #[test]
    fn cycles_and_excessive_nesting_fail_closed() {
        let no_env = |_: &str| false;

        // Self-referential cycle must fail closed (never silently expand to empty).
        let cycle_err = SourceFileFilter::from_settings_with_env(
            &s(&[
                ("EXCLUDED_SOURCE_FILE_NAMES", "$(LOOP_A)"),
                ("LOOP_A", "$(LOOP_B)"),
                ("LOOP_B", "$(LOOP_A)"),
            ]),
            no_env,
        )
        .unwrap_err();
        assert_eq!(cycle_err, "$(LOOP_A)");

        // Nesting deeper than MAX_LIST_EXPAND_DEPTH must fail closed.
        let mut deep = BTreeMap::new();
        deep.insert(
            "EXCLUDED_SOURCE_FILE_NAMES".to_string(),
            "$(V0)".to_string(),
        );
        for idx in 0..=MAX_LIST_EXPAND_DEPTH {
            deep.insert(format!("V{idx}"), format!("$(V{})", idx + 1));
        }
        deep.insert(
            format!("V{}", MAX_LIST_EXPAND_DEPTH + 1),
            "Leaf.swift".to_string(),
        );
        assert!(SourceFileFilter::from_settings_with_env(&deep, no_env).is_err());
    }

    #[test]
    fn unsupported_modifiers_malformed_xcode_builtins_defaults_env_and_raw_conditional_fail_closed()
    {
        let no_env = |_: &str| false;

        // Modifier on unset var, unknown modifier on defined var, malformed/unbalanced syntax,
        // empty ref, nested unresolved ref, and Xcode built-ins (including WITH `:default=...`)
        // all fail closed.
        for bad in [
            "$(UNSET_VAR:lower)",
            "$(UNSET_VAR:bogusmod)",
            "$(DEFINED_VAR:bogusmod)",
            "$(UNBALANCED",
            "prefix_${UNBALANCED",
            "$()",
            "${}",
            "$($(OUTER_UNSET))",
            "$(arch)/ArchOnly.swift",
            "$(CURRENT_ARCH)/ArchOnly.swift",
            "$(BUILT_PRODUCTS_DIR)/Gen.swift",
            "$(SRCROOT)/MissingSrcroot.swift",
            "$(CONFIGURATION)/MissingCfg.swift",
            "$(SWIFT_PLATFORM_TARGET_PREFIX).swift",
            "$(SWIFT_PLATFORM_TARGET_PREFIX:default=fallback.swift)",
            "$(BUILT_PRODUCTS_DIR:default=/tmp)/Gen.swift",
            "$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/Asset.dat",
            "$(CLANG_UNKNOWN_FUTURE_FLAG).c",
        ] {
            let err = SourceFileFilter::from_settings_with_env(
                &s(&[
                    ("EXCLUDED_SOURCE_FILE_NAMES", bad),
                    ("DEFINED_VAR", "Hello.swift"),
                ]),
                no_env,
            )
            .expect_err(&format!("expected fail-closed for {bad}"));
            assert_eq!(err, bad, "error should preserve offending token for {bad}");
        }

        // Same fail-closed discipline applies to INCLUDED_SOURCE_FILE_NAMES even when EXCLUDED is unset.
        assert!(SourceFileFilter::from_settings_with_env(
            &s(&[("INCLUDED_SOURCE_FILE_NAMES", "$(UNSET_VAR:lower)")]),
            no_env,
        )
        .is_err());
        assert!(SourceFileFilter::from_settings_with_env(
            &s(&[(
                "INCLUDED_SOURCE_FILE_NAMES",
                "$(SWIFT_PLATFORM_TARGET_PREFIX).swift"
            )]),
            no_env,
        )
        .is_err());

        // When SRCROOT / CONFIGURATION ARE defined in settings, they resolve cleanly.
        let resolved_builtin = SourceFileFilter::from_settings_with_env(
            &s(&[
                (
                    "EXCLUDED_SOURCE_FILE_NAMES",
                    "$(SRCROOT)/$(CONFIGURATION)/Gen.swift",
                ),
                ("SRCROOT", "/Repo"),
                ("CONFIGURATION", "Debug"),
            ]),
            no_env,
        )
        .unwrap()
        .unwrap();
        assert!(!resolved_builtin.keeps(Path::new("/Repo/Debug/Gen.swift")));
        assert!(resolved_builtin.keeps(Path::new("/Repo/Release/Gen.swift")));

        // An unset build setting that IS present in the process environment fails closed BOTH
        // plainly AND when wrapped in `:default=...` (cannot bypass ambient env detection).
        for pat in [
            "$(MAYBE_INPUT_VIDEO_PATH)",
            "$(MAYBE_INPUT_VIDEO_PATH:default=Fallback.swift)",
            "prefix_$(MAYBE_INPUT_VIDEO_PATH:default=Fallback)_suffix.swift",
        ] {
            let env_err = SourceFileFilter::from_settings_with_env(
                &s(&[("EXCLUDED_SOURCE_FILE_NAMES", pat)]),
                |k| k == "MAYBE_INPUT_VIDEO_PATH",
            )
            .unwrap_err();
            assert_eq!(env_err, pat);
        }

        // Strict no-env mode (`--untrusted-pr`) fails closed on any unset macro without probing
        // host env, while still allowing fully resolved settings.
        assert_eq!(
            SourceFileFilter::from_settings_strict_no_env(&s(&[(
                "EXCLUDED_SOURCE_FILE_NAMES",
                "$(MAYBE_INPUT_VIDEO_PATH)",
            )]))
            .unwrap_err(),
            "$(MAYBE_INPUT_VIDEO_PATH)"
        );
        assert!(SourceFileFilter::from_settings_strict_no_env(&s(&[
            ("EXCLUDED_SOURCE_FILE_NAMES", "$(SRCROOT)/Drop.swift"),
            ("SRCROOT", "/Repo"),
        ]))
        .unwrap()
        .is_some());

        // Unevaluated conditional keys passed raw into `settings` fail closed.
        let cond_err = SourceFileFilter::from_settings_with_env(
            &s(&[(
                "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]",
                "SimOnly.swift",
            )]),
            no_env,
        )
        .unwrap_err();
        assert_eq!(cond_err, "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]");
    }

    #[test]
    fn evaluated_conditional_sdk_and_arch_settings_work_with_unset_macros() {
        use crate::xcconfig::{SettingsStack, XcconfigContext};
        use xcloom_core::config::ApplePlatform;

        let mut stack = SettingsStack::new();
        stack.push_settings_map(&s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES[arch=*]",
                "SignalTests/Assets/input_video.mp4",
            ),
            (
                "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]",
                "$(inherited) $(MAYBE_INPUT_VIDEO_PATH) SimOnly.swift",
            ),
            (
                "INCLUDED_SOURCE_FILE_NAMES[arch=*]",
                "$(MAYBE_INPUT_VIDEO_PATH)",
            ),
        ]));

        let sim_vals = stack
            .evaluate(&XcconfigContext::for_platform(
                ApplePlatform::IosSimulator,
                "Debug",
                None,
            ))
            .values;
        let sim_filter = SourceFileFilter::from_settings_with_env(&sim_vals, |_| false)
            .unwrap()
            .unwrap();
        assert!(!sim_filter.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));
        assert!(!sim_filter.keeps(Path::new("/Repo/SimOnly.swift")));
        assert!(sim_filter.keeps(Path::new("/Repo/Real.swift")));

        let ios_vals = stack
            .evaluate(&XcconfigContext::for_platform(
                ApplePlatform::Ios,
                "Debug",
                None,
            ))
            .values;
        let ios_filter = SourceFileFilter::from_settings_with_env(&ios_vals, |_| false)
            .unwrap()
            .unwrap();
        assert!(!ios_filter.keeps(Path::new("/Repo/SignalTests/Assets/input_video.mp4")));
        assert!(ios_filter.keeps(Path::new("/Repo/SimOnly.swift")));
    }

    #[test]
    fn settings_stack_evaluate_preserves_undef_defaults_and_indirect_wrappers_for_fail_closed() {
        use crate::xcconfig::{SettingsStack, XcconfigContext};
        use xcloom_core::config::ApplePlatform;

        let ctx = XcconfigContext::for_platform(ApplePlatform::MacOs, "Debug", None);

        // d1: Xcode built-in with `:default=` survives `SettingsStack::evaluate` and fails closed.
        let mut s1 = SettingsStack::new();
        s1.push_settings_map(&s(&[
            ("EXCLUDED_SOURCE_FILE_NAMES", "x_*.swift"),
            (
                "INCLUDED_SOURCE_FILE_NAMES",
                "x_$(SWIFT_PLATFORM_TARGET_PREFIX:default=ios).swift",
            ),
        ]));
        let vals1 = s1.evaluate(&ctx).values;
        assert!(
            vals1["INCLUDED_SOURCE_FILE_NAMES"].contains("SWIFT_PLATFORM_TARGET_PREFIX"),
            "evaluate must preserve undefined built-in :default=, got {:?}",
            vals1["INCLUDED_SOURCE_FILE_NAMES"]
        );
        assert!(
            SourceFileFilter::from_settings_pure(&vals1).is_err(),
            "built-in with :default= must fail closed even in pure planning"
        );
        assert!(
            SourceFileFilter::from_settings_with_env(&vals1, |_| false).is_err(),
            "built-in with :default= must fail closed"
        );

        // d2: Custom unset var with `:default=` survives `SettingsStack::evaluate`:
        // fails closed when set in ambient env or untrusted mode, resolves default when unset.
        let mut s2 = SettingsStack::new();
        s2.push_settings_map(&s(&[
            ("EXCLUDED_SOURCE_FILE_NAMES", "x_*.swift"),
            (
                "INCLUDED_SOURCE_FILE_NAMES",
                "x_$(REVIEW_ENV_PROBE_R2:default=ios).swift",
            ),
        ]));
        let vals2 = s2.evaluate(&ctx).values;
        assert!(
            SourceFileFilter::from_settings_with_env(&vals2, |k| k == "REVIEW_ENV_PROBE_R2")
                .is_err(),
            "env-defined custom var with :default= must fail closed after SettingsStack::evaluate"
        );
        assert!(
            SourceFileFilter::from_settings_strict_no_env(&vals2).is_err(),
            "untrusted strict mode must fail closed on :default= over undefined var without probing env"
        );
        let f2 = SourceFileFilter::from_settings_with_env(&vals2, |_| false)
            .expect("unset custom var with :default= must resolve cleanly when env is unset")
            .unwrap();
        assert!(f2.keeps(Path::new("/Repo/x_ios.swift")));
        assert!(!f2.keeps(Path::new("/Repo/x_macos.swift")));

        // Indirect inline wrapper (`A_WRAPPER` evaluated alphabetically before `EXCLUDED_*`):
        // fails closed BOTH through `SettingsStack::evaluate` AND direct `from_settings` map!
        let mut s3 = SettingsStack::new();
        s3.push_settings_map(&s(&[
            ("A_WRAPPER", "$(CURRENT_ARCH:default=arm64)"),
            ("EXCLUDED_SOURCE_FILE_NAMES", "prefix_$(A_WRAPPER).swift"),
        ]));
        let vals3 = s3.evaluate(&ctx).values;
        assert!(
            SourceFileFilter::from_settings_with_env(&vals3, |_| false).is_err(),
            "indirect wrapper :default= over Xcode built-in must fail closed after evaluate: {:?}",
            vals3["EXCLUDED_SOURCE_FILE_NAMES"]
        );
        let direct_wrap = s(&[
            ("A_WRAPPER", "$(CURRENT_ARCH:default=arm64)"),
            ("EXCLUDED_SOURCE_FILE_NAMES", "prefix_$(A_WRAPPER).swift"),
        ]);
        assert!(
            SourceFileFilter::from_settings_with_env(&direct_wrap, |_| false).is_err(),
            "indirect wrapper :default= over Xcode built-in must also fail closed on direct map"
        );

        // Indirect wrapper + modifier (`:lower`) must NOT mangle reserved var casing.
        let mut s4 = SettingsStack::new();
        s4.push_settings_map(&s(&[
            ("A_WRAPPER", "$(CURRENT_ARCH:default=arm64)"),
            ("EXCLUDED_SOURCE_FILE_NAMES", "$(A_WRAPPER:lower).swift"),
        ]));
        let vals4 = s4.evaluate(&ctx).values;
        assert!(
            SourceFileFilter::from_settings_with_env(&vals4, |_| false).is_err(),
            "modified wrapper over Xcode built-in must fail closed: {:?}",
            vals4["EXCLUDED_SOURCE_FILE_NAMES"]
        );

        // Reference cycle through `SettingsStack::evaluate` must fail closed (not collapse to "").
        let mut s5 = SettingsStack::new();
        s5.push_settings_map(&s(&[
            ("CYCLE_A", "$(CYCLE_B)"),
            ("CYCLE_B", "$(CYCLE_A)"),
            ("EXCLUDED_SOURCE_FILE_NAMES", "$(CYCLE_A)"),
        ]));
        let vals5 = s5.evaluate(&ctx).values;
        assert!(
            SourceFileFilter::from_settings_with_env(&vals5, |_| false).is_err(),
            "evaluated cycle must fail closed instead of collapsing to empty: {:?}",
            vals5["EXCLUDED_SOURCE_FILE_NAMES"]
        );
    }
}
