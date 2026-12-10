//! Pure-Rust recursive Xcode `.xcconfig` parser and 4-layer build setting evaluator.
//!
//! Supports:
//! - `#include "..."` (mandatory) and `#include? "..."` (optional) directives, resolved
//!   relative to the including `.xcconfig` directory (with `source_root` fallback), strictly
//!   confined inside `source_root`, and cycle-safe across circular & diamond include graphs.
//! - Line (`//`) comments plus trailing `\` line continuations (`/* ... */` is NOT treated as
//!   a comment, matching Xcode's `.xcconfig` parser).
//! - Conditional build setting keys (`KEY[sdk=iphoneos*][config=Release][arch=arm64] = ...`)
//!   with `*` and `?` glob matching.
//! - Xcode's lazy evaluation model ([`SettingsStack`]): build-system built-ins
//!   ([`xcode_builtin_settings`]), project `.xcconfig`, project `buildSettings`, target
//!   `.xcconfig`, target `buildSettings` (and command-line overrides) are kept unevaluated and
//!   expanded once per target, with `$(inherited)` / self-references reaching the level below.
//! - Nested `$(VAR)` / `${VAR}` (including `$(OUTER_$(INNER))`) and Xcode's modifiers
//!   (`rfc1034identifier`, `c99extidentifier`, `identifier`, `lower`, `upper`, `default=`, `dir`,
//!   `file`, `base`, `suffix`, `standardizepath`, `quote`), checked against
//!   `xcodebuild -showBuildSettings`.

use crate::pbxproj_build::ensure_path_confined_to_source_root;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::{read_bounded_regular_bytes, BoundedReadError};

const MAX_INCLUDE_DEPTH: usize = 32;
const MAX_TOTAL_INCLUDES: usize = 512;
/// Hard upper bound (4 MiB) on any single `.xcconfig` file read from disk.
pub const MAX_XCCONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Hard upper bound (256 KiB) on any single expanded build setting value to block billion-laughs OOM.
pub const MAX_BUILD_SETTING_VALUE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XcconfigContext {
    /// Active SDK canonical name (e.g. `"iphoneos26.0"` or `"iphoneos"`).
    pub sdk: String,
    /// Active configuration name (e.g. `"Release"` or `"Debug"`).
    pub config: String,
    /// Active target architecture (e.g. `"arm64"`).
    pub arch: String,
}

impl Default for XcconfigContext {
    fn default() -> Self {
        Self {
            sdk: "iphoneos".to_string(),
            config: "Release".to_string(),
            arch: "arm64".to_string(),
        }
    }
}

impl XcconfigContext {
    pub fn for_ios(config: &str, sdk_version: Option<&str>) -> Self {
        Self::for_platform(ApplePlatform::Ios, config, sdk_version)
    }

    pub fn for_platform(platform: ApplePlatform, config: &str, sdk_version: Option<&str>) -> Self {
        let prefix = match platform {
            ApplePlatform::Ios => "iphoneos",
            ApplePlatform::IosSimulator => "iphonesimulator",
            ApplePlatform::MacOs => "macosx",
            ApplePlatform::TvOs => "appletvos",
            ApplePlatform::WatchOs => "watchos",
            ApplePlatform::VisionOs => "xros",
        };
        let sdk = match sdk_version.filter(|s| !s.trim().is_empty()) {
            Some(ver) => {
                let v = ver.trim();
                let matches_platform_sdk = v.starts_with(prefix)
                    || (platform == ApplePlatform::WatchOs && v.starts_with("watchsimulator"))
                    || (platform == ApplePlatform::TvOs && v.starts_with("appletvsimulator"))
                    || (platform == ApplePlatform::VisionOs && v.starts_with("xrsimulator"));
                if matches_platform_sdk {
                    v.to_string()
                } else {
                    format!("{prefix}{v}")
                }
            }
            None => prefix.to_string(),
        };
        Self {
            sdk,
            config: if config.trim().is_empty() {
                "Release".to_string()
            } else {
                config.trim().to_string()
            },
            arch: "arm64".to_string(),
        }
    }

    pub fn matches_conditions(&self, clauses: &[ConditionalClause]) -> bool {
        for clause in clauses {
            let matched = match clause.axis.as_str() {
                "sdk" => wildcard_match(&clause.pattern, &self.sdk, false),
                "config" => wildcard_match(&clause.pattern, &self.config, true),
                "arch" => wildcard_match(&clause.pattern, &self.arch, false),
                "variant" => wildcard_match(&clause.pattern, "normal", true),
                _ => false,
            };
            if !matched {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalClause {
    pub axis: String,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSettingKey {
    pub base_key: String,
    pub conditions: Vec<ConditionalClause>,
}

/// Parse a setting key such as `OTHER_LDFLAGS[sdk=iphoneos*][arch=arm64]` into its base key
/// and ordered conditional clauses.
pub fn parse_setting_key(raw_key: &str) -> Result<ParsedSettingKey> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        bail!("empty build setting key");
    }
    let Some(first_bracket) = trimmed.find('[') else {
        return Ok(ParsedSettingKey {
            base_key: trimmed.to_string(),
            conditions: Vec::new(),
        });
    };

    let base_key = trimmed[..first_bracket].trim().to_string();
    if base_key.is_empty() {
        bail!("missing base setting name before '[' in '{trimmed}'");
    }

    let mut conditions = Vec::new();
    let mut rest = &trimmed[first_bracket..];
    while !rest.is_empty() {
        if !rest.starts_with('[') {
            bail!("unexpected trailing characters '{rest}' in conditional key '{trimmed}'");
        }
        let Some(close_idx) = rest.find(']') else {
            bail!("unterminated '[' in conditional key '{trimmed}'");
        };
        let inside = rest[1..close_idx].trim();
        let Some((axis, pattern)) = inside.split_once('=') else {
            bail!("conditional clause '[{inside}]' missing '=' in '{trimmed}'");
        };
        let axis_clean = axis.trim().to_ascii_lowercase();
        if axis_clean.is_empty() {
            bail!("conditional clause '[{inside}]' has empty axis in '{trimmed}'");
        }
        conditions.push(ConditionalClause {
            axis: axis_clean,
            pattern: pattern.trim().to_string(),
        });
        rest = rest[close_idx + 1..].trim();
    }

    Ok(ParsedSettingKey {
        base_key,
        conditions,
    })
}

/// Parse and evaluate an `.xcconfig` file (recursively following `#include` & `#include?`)
/// on top of `inherited_base` settings, confining all file reads inside `source_root`.
/// Evaluation is lazy (see [`SettingsStack`]).
pub fn load_and_eval_xcconfig(
    path: &Path,
    source_root: &Path,
    ctx: &XcconfigContext,
    inherited_base: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut stack = SettingsStack::from_values(inherited_base);
    stack.push_xcconfig_file(path, source_root)?;
    Ok(stack.evaluate(ctx).values)
}

/// Parse an in-memory `.xcconfig` string without disk includes (useful for unit tests and inline configs).
pub fn eval_xcconfig_str(
    content: &str,
    ctx: &XcconfigContext,
    inherited_base: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut stack = SettingsStack::from_values(inherited_base);
    stack.push_xcconfig_str(content)?;
    Ok(stack.evaluate(ctx).values)
}

/// Apply a dictionary of build settings (such as `XCBuildConfiguration.buildSettings` from
/// `project.pbxproj`) on top of `state`, in Xcode's order (see
/// [`SettingsStack::push_settings_map`]), and re-evaluate.
pub fn apply_build_settings_map(
    state: &mut BTreeMap<String, String>,
    raw_map: &BTreeMap<String, String>,
    ctx: &XcconfigContext,
) {
    let mut stack = SettingsStack::from_values(state);
    stack.push_settings_map(raw_map);
    *state = stack.evaluate(ctx).values;
}

/// Expand one value against already-evaluated `vars`, with `$(inherited)` standing for
/// `inherited_val` (see [`SettingsStack`] for the reference and modifier rules).
pub fn expand_xcconfig_value(
    raw_val: &str,
    vars: &BTreeMap<String, String>,
    inherited_val: &str,
) -> String {
    let stack = SettingsStack::from_values(vars);
    let mut ev = Evaluator::new(&stack, &XcconfigContext::default());
    ev.inherited_override = Some(inherited_val.to_string());
    ev.expand_str(raw_val, None).trim().to_string()
}

/// Expand `$(VAR)` / `${VAR}` references (with modifiers) in `input` against `vars`, whose
/// values may themselves contain references. References to names `vars` does not define are
/// left as written.
pub fn expand_with_values(input: &str, vars: &BTreeMap<String, String>) -> String {
    let stack = SettingsStack::from_values(vars);
    Evaluator::new(&stack, &XcconfigContext::default()).expand_str(input, None)
}

/// One `KEY[condition...] = value` assignment; the value is kept unevaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingAssignment {
    pub key: ParsedSettingKey,
    pub value: String,
}

/// Result of [`SettingsStack::evaluate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvaluatedSettings {
    /// Every setting with at least one assignment whose conditions match, fully expanded.
    pub values: BTreeMap<String, String>,
    /// Problems found while expanding (unknown modifiers, reference cycles), each once.
    pub diagnostics: Vec<String>,
}

/// Diagnostic prefix emitted when a `baseConfigurationReference` `.xcconfig` file is missing on
/// disk. Project-level missing files fail parsing immediately; target-level missing files attach
/// a target-scoped `UnsupportedInput` so unrelated sibling targets continue to build (matching
/// Xcode 27.2).
pub const MISSING_BASE_XCCONFIG_PREFIX: &str =
    "Unable to open baseConfigurationReference .xcconfig ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingBaseXcconfig {
    pub path: PathBuf,
    pub configuration: String,
}

impl MissingBaseXcconfig {
    pub fn format_message(&self) -> String {
        format!(
            "{MISSING_BASE_XCCONFIG_PREFIX}'{}' for configuration '{}'",
            self.path.display(),
            self.configuration
        )
    }
}

/// Build settings in Xcode's evaluation model: every assignment of every level is kept
/// unevaluated, in precedence order (lowest first: build-system defaults, project `.xcconfig`,
/// project `buildSettings`, target `.xcconfig`, target `buildSettings`, command line), and only
/// the final values are expanded, for one target / configuration / SDK at a time.
///
/// Reference rules (each checked against `xcodebuild -showBuildSettings`):
/// - `$(NAME)` / `${NAME}` expand to NAME's final value, whichever level assigned the pieces it
///   refers to, so `PRODUCT_BUNDLE_IDENTIFIER = x.$(PRODUCT_NAME:rfc1034identifier)` in a project
///   `.xcconfig` sees the target's `PRODUCT_NAME`. Names may be nested: `$(A_$(B))`.
/// - `$(inherited)`, and a setting's reference to itself (`FOO = $(FOO) -x`), expand to the
///   value of the next lower matching assignment of that setting; at the bottom they are empty.
/// - Within one `.xcconfig` (with its includes) later assignments sit above earlier ones; within
///   one `buildSettings` dictionary keys apply in [`SettingsStack::push_settings_map`] order.
/// - A reference cycle expands to empty (with a diagnostic). `$()` is empty.
/// - A name no level assigns and that is not a modelled built-in is left as written: XCLoom
///   cannot tell an undefined setting (empty in Xcode) from an Xcode built-in it does not model
///   (`$(BUILT_PRODUCTS_DIR)`), and must not turn the latter into an empty path.
///
/// Modifiers, chained with `:` (`$(NAME:lower:rfc1034identifier)`): `rfc1034identifier`,
/// `c99extidentifier`, `identifier`, `lower`, `upper`, `default=VALUE` (when NAME is empty or
/// unset), `dir`, `file`, `base`, `suffix`, `standardizepath`, `quote`. An unknown modifier
/// leaves the value unchanged, as Xcode does, and is reported in
/// [`EvaluatedSettings::diagnostics`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsStack {
    assignments: Vec<SettingAssignment>,
    missing_base_xcconfigs: Vec<MissingBaseXcconfig>,
}

impl SettingsStack {
    pub fn new() -> Self {
        Self::default()
    }

    /// A stack whose only level holds `values` as unconditional assignments.
    pub fn from_values(values: &BTreeMap<String, String>) -> Self {
        let mut s = Self::new();
        s.push_values(values);
        s
    }

    pub fn assignments(&self) -> &[SettingAssignment] {
        &self.assignments
    }

    /// Add one assignment above every existing one.
    pub fn push(&mut self, key: ParsedSettingKey, value: impl Into<String>) {
        self.assignments.push(SettingAssignment {
            key,
            value: value.into(),
        });
    }

    /// Add an unconditional `name = value` above every existing assignment.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.push(
            ParsedSettingKey {
                base_key: name.to_string(),
                conditions: Vec::new(),
            },
            value,
        );
    }

    /// Add `values` as unconditional assignments (one level, name order).
    pub fn push_values(&mut self, values: &BTreeMap<String, String>) {
        for (k, v) in values {
            self.set(k, v.clone());
        }
    }

    /// Add every assignment of `other` above the existing ones.
    pub fn extend(&mut self, other: &SettingsStack) {
        self.assignments.extend(other.assignments.iter().cloned());
        for m in &other.missing_base_xcconfigs {
            if !self.missing_base_xcconfigs.contains(m) {
                self.missing_base_xcconfigs.push(m.clone());
            }
        }
    }

    pub fn record_missing_base_xcconfig(&mut self, path: PathBuf, configuration: String) {
        let entry = MissingBaseXcconfig {
            path,
            configuration,
        };
        if !self.missing_base_xcconfigs.contains(&entry) {
            self.missing_base_xcconfigs.push(entry);
        }
    }

    pub fn missing_base_xcconfigs(&self) -> &[MissingBaseXcconfig] {
        &self.missing_base_xcconfigs
    }

    /// Add the assignments of an `.xcconfig` file (and its `#include`s) in file order.
    /// Rejects any `#include` or `#include?` whose resolved path escapes `source_root`.
    pub fn push_xcconfig_file(&mut self, path: &Path, source_root: &Path) -> Result<()> {
        self.push_xcconfig_file_inner(path, source_root, false)
    }

    /// Add the assignments of an `.xcconfig` file (and its `#include`s) in file order,
    /// silently skipping optional `#include?` directives whose resolved path escapes
    /// `source_root` (without probing or reading outside `source_root`). Mandatory `#include`
    /// directives escaping `source_root` still fail closed.
    pub fn push_xcconfig_file_ignoring_external_optional_includes(
        &mut self,
        path: &Path,
        source_root: &Path,
    ) -> Result<()> {
        self.push_xcconfig_file_inner(path, source_root, true)
    }

    fn push_xcconfig_file_inner(
        &mut self,
        path: &Path,
        source_root: &Path,
        ignore_external_optional_includes: bool,
    ) -> Result<()> {
        ensure_path_confined_to_source_root(path, source_root, ".xcconfig file")?;
        let mut state = XcconfigCollectState {
            source_root,
            ignore_external_optional_includes,
            active_stack: BTreeSet::new(),
            total_includes: 0,
            out: Vec::new(),
        };
        collect_xcconfig_statements(path, false, 0, &mut state)?;
        for (k, v) in state.out {
            self.push(k, v);
        }
        Ok(())
    }

    /// Add the assignments of an in-memory `.xcconfig` (no `#include` resolution).
    pub fn push_xcconfig_str(&mut self, content: &str) -> Result<()> {
        for stmt in tokenize_xcconfig_statements(content)? {
            if let RawXcconfigStmt::Assignment { key, value } = stmt {
                self.push(parse_setting_key(&key)?, value);
            }
        }
        Ok(())
    }

    /// Add one `buildSettings` dictionary as one level. A dictionary has no order of its own;
    /// Xcode applies its keys sorted by the key with its conditions in axis order
    /// (`K` < `K[config=Debug]` < `K[config=Debug][sdk=iphoneos*]` < `K[sdk=*]` <
    /// `K[sdk=iphoneos*]`), so `$(inherited)` in a conditional key sees the unconditional one.
    /// Two keys that differ only in the order of their conditions are one assignment (the first).
    /// Keys that do not parse are ignored.
    pub fn push_settings_map(&mut self, raw_map: &BTreeMap<String, String>) {
        let mut parsed: BTreeMap<String, (ParsedSettingKey, &String)> = BTreeMap::new();
        for (k, v) in raw_map {
            let Ok(mut pk) = parse_setting_key(k) else {
                continue;
            };
            pk.conditions.sort_by(|a, b| a.axis.cmp(&b.axis));
            let mut norm = pk.base_key.clone();
            for c in &pk.conditions {
                norm.push_str(&format!("[{}={}]", c.axis, c.pattern));
            }
            parsed.entry(norm).or_insert((pk, v));
        }
        for (_, (pk, v)) in parsed {
            self.push(pk, v.clone());
        }
    }

    /// `true` when some assignment of `name` applies under `ctx`.
    pub fn assigns(&self, name: &str, ctx: &XcconfigContext) -> bool {
        self.assignments
            .iter()
            .any(|a| a.key.base_key == name && ctx.matches_conditions(&a.key.conditions))
    }

    /// Final value of every assigned setting under `ctx`.
    pub fn evaluate(&self, ctx: &XcconfigContext) -> EvaluatedSettings {
        let mut ev = Evaluator::new(self, ctx);
        let names: Vec<&str> = ev.defs.keys().copied().collect();
        let mut values = BTreeMap::new();
        for name in names {
            let level = ev.defs[name].len();
            let val = if matches!(
                name,
                "EXCLUDED_SOURCE_FILE_NAMES" | "INCLUDED_SOURCE_FILE_NAMES"
            ) {
                ev.value_of_preserving_undef_defaults(name, level)
            } else {
                ev.value_of(name, level)
            };
            values.insert(name.to_string(), val);
        }
        let mut diagnostics: Vec<String> = ev.diagnostics.into_iter().collect();
        for m in &self.missing_base_xcconfigs {
            let msg = m.format_message();
            if !diagnostics.contains(&msg) {
                diagnostics.push(msg);
            }
        }
        EvaluatedSettings {
            values,
            diagnostics,
        }
    }
}

/// Bound on nested setting evaluations (a chain `A -> B -> C ...`), far above real projects.
const MAX_EVAL_DEPTH: usize = 256;

struct Evaluator<'a> {
    /// Matching assignments per setting name, lowest first.
    defs: BTreeMap<&'a str, Vec<&'a str>>,
    /// `(name, level)` -> value of the name with only its lowest `level` assignments visible.
    memo: BTreeMap<(&'a str, usize), String>,
    /// Separate memo used while expanding source-filter settings (`EXCLUDED_SOURCE_FILE_NAMES` /
    /// `INCLUDED_SOURCE_FILE_NAMES`) with `preserve_undef_defaults == true`, so undefined
    /// `$(VAR:default=...)` references (including through wrapper settings) stay visible to
    /// `SourceFileFilter` for Xcode built-in and ambient-env fail-closed checks.
    preserve_memo: BTreeMap<(&'a str, usize), String>,
    preserve_undef_defaults: bool,
    active: BTreeSet<(&'a str, usize)>,
    depth: usize,
    diagnostics: BTreeSet<String>,
    /// Value of `$(inherited)` outside any assignment (for [`expand_xcconfig_value`]).
    inherited_override: Option<String>,
}

impl<'a> Evaluator<'a> {
    fn new(stack: &'a SettingsStack, ctx: &XcconfigContext) -> Self {
        let mut defs: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
        for a in &stack.assignments {
            if ctx.matches_conditions(&a.key.conditions) {
                defs.entry(a.key.base_key.as_str())
                    .or_default()
                    .push(a.value.as_str());
            }
        }
        Self {
            defs,
            memo: BTreeMap::new(),
            preserve_memo: BTreeMap::new(),
            preserve_undef_defaults: false,
            active: BTreeSet::new(),
            depth: 0,
            diagnostics: BTreeSet::new(),
            inherited_override: None,
        }
    }

    fn value_of_preserving_undef_defaults(&mut self, name: &'a str, level: usize) -> String {
        let prev = self.preserve_undef_defaults;
        self.preserve_undef_defaults = true;
        let out = self.value_of(name, level);
        self.preserve_undef_defaults = prev;
        out
    }

    fn value_of(&mut self, name: &'a str, level: usize) -> String {
        if level == 0 {
            return String::new();
        }
        let memo = if self.preserve_undef_defaults {
            &self.preserve_memo
        } else {
            &self.memo
        };
        if let Some(v) = memo.get(&(name, level)) {
            return v.clone();
        }
        if self.active.contains(&(name, level)) {
            self.diagnostics.insert(format!(
                "build setting {name} refers to itself through other settings; the cycle expands to an empty value"
            ));
            return if self.preserve_undef_defaults {
                format!("$({name}:cycle)")
            } else {
                String::new()
            };
        }
        if self.depth >= MAX_EVAL_DEPTH {
            self.diagnostics.insert(format!(
                "build setting {name}: references nest deeper than {MAX_EVAL_DEPTH} levels; expanded as empty"
            ));
            return if self.preserve_undef_defaults {
                format!("$({name}:depth_exceeded)")
            } else {
                String::new()
            };
        }
        let raw = self.defs[name][level - 1];
        self.active.insert((name, level));
        self.depth += 1;
        let v = self.expand_str(raw, Some((name, level - 1)));
        self.depth -= 1;
        self.active.remove(&(name, level));
        let v = v.trim().to_string();
        if self.preserve_undef_defaults {
            self.preserve_memo.insert((name, level), v.clone());
        } else {
            self.memo.insert((name, level), v.clone());
        }
        v
    }

    /// Expand every reference in `s`. `current` is the setting being defined and the level
    /// below its assignment, which `$(inherited)` and self-references read.
    fn expand_str(&mut self, s: &str, current: Option<(&'a str, usize)>) -> String {
        let s = truncate_utf8_at_limit(s, MAX_BUILD_SETTING_VALUE_BYTES);
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len().min(MAX_BUILD_SETTING_VALUE_BYTES));
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() {
                if matches!(bytes[i + 1], b'(' | b'{') {
                    if let Some(end) = reference_end(s, i) {
                        let rep = self.resolve_reference(s, i, end, current);
                        if !push_str_bounded(&mut out, &rep, MAX_BUILD_SETTING_VALUE_BYTES) {
                            return out;
                        }
                        i = end + 1;
                        continue;
                    }
                } else if bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_' {
                    let end = unbraced_reference_end(s, i);
                    let rep = self.resolve_unbraced_reference(s, i, end, current);
                    if !push_str_bounded(&mut out, &rep, MAX_BUILD_SETTING_VALUE_BYTES) {
                        return out;
                    }
                    i = end;
                    continue;
                }
            }
            let ch = s[i..].chars().next().unwrap();
            if out.len() + ch.len_utf8() > MAX_BUILD_SETTING_VALUE_BYTES {
                return out;
            }
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    /// Expansion of an unbraced reference `s[start..end]` (`$NAME` or `$PREFIX_$(INNER)`),
    /// matching Xcode's `SWBMacro` grammar (e.g. `$SRCROOT/foo`, `$AVAILABLE_$(SDK_VERSION_MAJOR)`).
    fn resolve_unbraced_reference(
        &mut self,
        s: &str,
        start: usize,
        end: usize,
        current: Option<(&'a str, usize)>,
    ) -> String {
        let raw_name = &s[start + 1..end];
        let name = self.expand_str(raw_name, current).trim().to_string();
        if name.is_empty() {
            return "$".to_string();
        }
        if name.eq_ignore_ascii_case("inherited") || current.is_some_and(|(cur, _)| cur == name) {
            return match current {
                Some((cur, below)) => self.value_of(cur, below),
                None => self.inherited_override.clone().unwrap_or_default(),
            };
        }
        if let Some((&key, defs)) = self.defs.get_key_value(name.as_str()) {
            let level = defs.len();
            return self.value_of(key, level);
        }
        // Unknown unbraced setting: preserve `$NAME` verbatim (with nested references expanded),
        // matching Xcode's handling of literal `$` values like `e$f`.
        format!("${name}")
    }

    /// Expansion of the reference `s[start..=end]` (`$(` ... `)` or `${` ... `}`).
    fn resolve_reference(
        &mut self,
        s: &str,
        start: usize,
        end: usize,
        current: Option<(&'a str, usize)>,
    ) -> String {
        let inner = &s[start + 2..end];
        let parts = split_top_level_colons(inner);
        let name = self.expand_str(parts[0], current).trim().to_string();
        let modifiers: Vec<String> = parts[1..]
            .iter()
            .map(|m| self.expand_str(m, current))
            .collect();

        let mut value: Option<String> = if name.is_empty() {
            Some(String::new())
        } else if name.eq_ignore_ascii_case("inherited")
            || current.is_some_and(|(cur, _)| cur == name)
        {
            Some(match current {
                Some((cur, below)) => self.value_of(cur, below),
                None => self.inherited_override.clone().unwrap_or_default(),
            })
        } else if let Some((&key, defs)) = self.defs.get_key_value(name.as_str()) {
            let level = defs.len();
            Some(self.value_of(key, level))
        } else {
            None
        };

        if self.preserve_undef_defaults
            && !modifiers.is_empty()
            && let Some(ref v) = value
            && (v.contains("$(") || v.contains("${"))
        {
            let (open, close) = if s.as_bytes()[start + 1] == b'(' {
                ("$(", ")")
            } else {
                ("${", "}")
            };
            let mut lit = format!("{open}{v}");
            for m in &modifiers {
                lit.push(':');
                lit.push_str(m);
            }
            lit.push_str(close);
            return lit;
        }

        if !(self.preserve_undef_defaults && value.is_none()) {
            for m in &modifiers {
                let m = m.trim();
                if let Some(dflt) = m.strip_prefix("default=") {
                    if value.as_deref().is_none_or(str::is_empty) {
                        value = Some(dflt.to_string());
                    }
                    continue;
                }
                if let Some(v) = value.as_deref() {
                    match apply_setting_modifier(v, m) {
                        Some(nv) => value = Some(nv),
                        None => {
                            self.diagnostics.insert(format!(
                                "unknown build setting modifier ':{m}' in $({inner}); the value is used unmodified, as Xcode does"
                            ));
                        }
                    }
                }
            }
        }

        value.unwrap_or_else(|| {
            // Unknown name: keep the reference as written, with nested references expanded.
            let (open, close) = if s.as_bytes()[start + 1] == b'(' {
                ("$(", ")")
            } else {
                ("${", "}")
            };
            let mut lit = format!("{open}{name}");
            for m in &modifiers {
                lit.push(':');
                lit.push_str(m);
            }
            lit.push_str(close);
            lit
        })
    }
}

/// End byte index (exclusive) of an unbraced reference starting at `s[start]` (`$NAME` or
/// `$PREFIX_$(INNER)`). Consumes ASCII identifier chars `[A-Za-z0-9_]` and any adjacent nested
/// `$(...)` / `${...}` macro references.
fn unbraced_reference_end(s: &str, start: usize) -> usize {
    let b = s.as_bytes();
    let mut j = start + 1;
    while j < b.len() {
        if b[j].is_ascii_alphanumeric() || b[j] == b'_' {
            j += 1;
        } else if b[j] == b'$' && j + 1 < b.len() && matches!(b[j + 1], b'(' | b'{') {
            if let Some(sub_end) = reference_end(s, j) {
                j = sub_end + 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    j
}

/// Index of the delimiter closing the reference that opens at `s[start]` (`$(` or `${`),
/// counting nested references.
pub(crate) fn reference_end(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    if start + 1 >= b.len() || b[start] != b'$' || !matches!(b[start + 1], b'(' | b'{') {
        return None;
    }
    let closer = |open: u8| if open == b'(' { b')' } else { b'}' };
    let mut stack = vec![closer(b[start + 1])];
    let mut j = start + 2;
    while j < b.len() {
        if b[j] == b'$' && j + 1 < b.len() && matches!(b[j + 1], b'(' | b'{') {
            stack.push(closer(b[j + 1]));
            j += 2;
            continue;
        }
        if Some(&b[j]) == stack.last() {
            stack.pop();
            if stack.is_empty() {
                return Some(j);
            }
        }
        j += 1;
    }
    None
}

/// Split a reference body at `:` outside nested references: `NAME:mod1:mod2`.
pub(crate) fn split_top_level_colons(inner: &str) -> Vec<&str> {
    let b = inner.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut last = 0usize;
    let mut j = 0usize;
    while j < b.len() {
        if b[j] == b'$' && j + 1 < b.len() && matches!(b[j + 1], b'(' | b'{') {
            depth += 1;
            j += 2;
            continue;
        }
        match b[j] {
            b')' | b'}' if depth > 0 => depth -= 1,
            b':' if depth == 0 => {
                parts.push(&inner[last..j]);
                last = j + 1;
            }
            _ => {}
        }
        j += 1;
    }
    parts.push(&inner[last..]);
    parts
}

/// Apply one Xcode build-setting modifier; `None` for a modifier Xcode does not define.
/// Each transformation matches `xcodebuild -showBuildSettings` (see the module tests).
pub fn apply_setting_modifier(val: &str, modifier: &str) -> Option<String> {
    fn replace_leading_digit(mut s: String, with: char) -> String {
        if s.starts_with(|c: char| c.is_ascii_digit()) {
            s.replace_range(0..1, &with.to_string());
        }
        s
    }
    fn file_part(v: &str) -> &str {
        v.rsplit_once('/').map_or(v, |(_, f)| f)
    }
    Some(match modifier {
        "" => val.to_string(),
        // Letters, digits and '-' only; everything else (including '.') becomes '-', and a
        // leading digit too.
        "rfc1034identifier" => replace_leading_digit(
            val.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect(),
            '-',
        ),
        // C99 extended identifier: '_', ASCII letters/digits and non-ASCII letters/digits.
        "c99extidentifier" => replace_leading_digit(
            val.chars()
                .map(|c| {
                    if c == '_'
                        || c.is_ascii_alphanumeric()
                        || (!c.is_ascii() && c.is_alphanumeric())
                    {
                        c
                    } else {
                        '_'
                    }
                })
                .collect(),
            '_',
        ),
        "identifier" => replace_leading_digit(
            val.chars()
                .map(|c| {
                    if c == '_' || c.is_ascii_alphanumeric() {
                        c
                    } else {
                        '_'
                    }
                })
                .collect(),
            '_',
        ),
        "lower" => val.to_lowercase(),
        "upper" => val.to_uppercase(),
        "dir" => {
            if val.is_empty() {
                String::new()
            } else {
                match val.rfind('/') {
                    Some(i) => val[..=i].to_string(),
                    None => "./".to_string(),
                }
            }
        }
        "file" => file_part(val).to_string(),
        "base" => {
            let f = file_part(val);
            match f.rfind('.') {
                Some(i) => f[..i].to_string(),
                None => f.to_string(),
            }
        }
        "suffix" => {
            let f = file_part(val);
            match f.rfind('.') {
                Some(i) => f[i..].to_string(),
                None => String::new(),
            }
        }
        "standardizepath" => standardize_path(val),
        "quote" => {
            let mut out = String::with_capacity(val.len());
            for c in val.chars() {
                if matches!(c, ' ' | '\t' | '\n' | '"' | '\'' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
            out
        }
        _ => return None,
    })
}

/// Lexical path standardisation matching Xcode's `:standardizepath` (`SWBMacro`):
/// - Empty string stays empty.
/// - Absolute paths drop `.` and empty components, fold `..` (clamped at `/`), and drop trailing `/`.
/// - Relative paths drop `.` and empty components, keep `..` without folding, and return `.` if empty.
fn standardize_path(p: &str) -> String {
    if p.is_empty() {
        return String::new();
    }
    let absolute = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in p.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if absolute {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            c => parts.push(c),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// Compute `(SDK_VERSION_MAJOR, SDK_VERSION_MINOR, SDK_VERSION_ACTUAL)` from a dotted SDK version
/// string (e.g. `"27.0"` -> `(270000, 270000, 270000)`, `"15.4"` -> `(150000, 150400, 150400)`,
/// `"10.15.6"` -> `(101500, 101500, 101506)`), matching `xcodebuild -showBuildSettings`.
pub fn xcode_sdk_version_components(ver: &str) -> Option<(u32, u32, u32)> {
    let mut parts = ver.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let sdk_minor = major
        .checked_mul(10_000)?
        .checked_add(minor.checked_mul(100)?)?;
    let sdk_actual = sdk_minor.checked_add(patch)?;
    let sdk_major = if major == 10 {
        sdk_minor
    } else {
        major.checked_mul(10_000)?
    };
    Some((sdk_major, sdk_minor, sdk_actual))
}

/// Settings Xcode's build system provides for an iOS device build of one target (the subset
/// XCLoom models), as the lowest level of a [`SettingsStack`]: values verified against
/// `xcodebuild -showBuildSettings -sdk iphoneos`. `SDK_NAME` / `SDK_VERSION` are only present
/// when the SDK version is known. `EXECUTABLE_NAME` and `PRODUCT_MODULE_NAME` are the defaults
/// Xcode derives from `PRODUCT_NAME`.
pub fn xcode_builtin_settings(
    ctx: &XcconfigContext,
    project_file: &Path,
    project_dir: &Path,
    target_name: &str,
    product_type: Option<&str>,
    development_region: Option<&str>,
) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        m.insert(k.to_string(), v);
    };
    let project_name = project_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let dir = project_dir.display().to_string();
    put("PROJECT_NAME", project_name.clone());
    put("PROJECT", project_name);
    put("PROJECT_FILE_PATH", project_file.display().to_string());
    put("PROJECT_DIR", dir.clone());
    put("SRCROOT", dir.clone());
    put("SOURCE_ROOT", dir);
    put("TARGET_NAME", target_name.to_string());
    put("TARGETNAME", target_name.to_string());
    put("CONFIGURATION", ctx.config.clone());
    put("CURRENT_VARIANT", "normal".into());
    let (plat_name, eff_plat, eff_plat_suffix, plat_display, plat_family) =
        if ctx.sdk.starts_with("iphonesimulator") {
            (
                "iphonesimulator",
                "-iphonesimulator",
                "simulator",
                "iOS Simulator",
                "iOS",
            )
        } else if ctx.sdk.starts_with("macosx") {
            ("macosx", "", "os", "macOS", "macOS")
        } else if ctx.sdk.starts_with("appletvsimulator") {
            (
                "appletvsimulator",
                "-appletvsimulator",
                "simulator",
                "tvOS Simulator",
                "tvOS",
            )
        } else if ctx.sdk.starts_with("appletvos") {
            ("appletvos", "-appletvos", "os", "tvOS", "tvOS")
        } else if ctx.sdk.starts_with("watchsimulator") {
            (
                "watchsimulator",
                "-watchsimulator",
                "simulator",
                "watchOS Simulator",
                "watchOS",
            )
        } else if ctx.sdk.starts_with("watchos") {
            ("watchos", "-watchos", "os", "watchOS", "watchOS")
        } else if ctx.sdk.starts_with("xrsimulator") {
            (
                "xrsimulator",
                "-xrsimulator",
                "simulator",
                "visionOS Simulator",
                "xrOS",
            )
        } else if ctx.sdk.starts_with("xros") {
            ("xros", "-xros", "os", "visionOS", "xrOS")
        } else {
            ("iphoneos", "-iphoneos", "os", "iOS", "iOS")
        };
    put("PLATFORM_NAME", plat_name.into());
    put("EFFECTIVE_PLATFORM_NAME", eff_plat.into());
    put("EFFECTIVE_PLATFORM_SUFFIX", eff_plat_suffix.into());
    put("PLATFORM_DISPLAY_NAME", plat_display.into());
    put("PLATFORM_FAMILY_NAME", plat_family.into());
    if let Some(ver) = ctx.sdk.strip_prefix(plat_name).filter(|v| !v.is_empty()) {
        put("SDK_NAME", ctx.sdk.clone());
        put("SDK_VERSION", ver.to_string());
        if let Some((maj, min, actual)) = xcode_sdk_version_components(ver) {
            put("SDK_VERSION_MAJOR", maj.to_string());
            put("SDK_VERSION_MINOR", min.to_string());
            put("SDK_VERSION_ACTUAL", actual.to_string());
            if plat_name == "macosx" {
                put("MAC_OS_X_VERSION_MAJOR", maj.to_string());
                put("MAC_OS_X_VERSION_MINOR", min.to_string());
                put("MAC_OS_X_VERSION_ACTUAL", actual.to_string());
            }
        }
    }
    put("LOCAL_LIBRARY_DIR", "/Library".into());
    put("LOCAL_APPS_DIR", "/Applications".into());
    put("LOCAL_ADMIN_APPS_DIR", "/Applications/Utilities".into());
    put("LOCAL_DEVELOPER_DIR", "/Library/Developer".into());
    put("SYSTEM_LIBRARY_DIR", "/System/Library".into());
    put(
        "DEVELOPMENT_LANGUAGE",
        development_region
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("en")
            .to_string(),
    );
    if let Some(pt) = product_type.filter(|s| !s.is_empty()) {
        put("PRODUCT_TYPE", pt.to_string());
    }
    put("EXECUTABLE_NAME", "$(PRODUCT_NAME)".into());
    put(
        "PRODUCT_MODULE_NAME",
        "$(PRODUCT_NAME:c99extidentifier)".into(),
    );
    m
}

pub(crate) fn truncate_utf8_at_limit(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(crate) fn push_str_bounded(out: &mut String, piece: &str, max_bytes: usize) -> bool {
    let remaining = max_bytes.saturating_sub(out.len());
    if piece.len() <= remaining {
        out.push_str(piece);
        true
    } else {
        out.push_str(truncate_utf8_at_limit(piece, remaining));
        false
    }
}

struct XcconfigCollectState<'a> {
    source_root: &'a Path,
    ignore_external_optional_includes: bool,
    active_stack: BTreeSet<PathBuf>,
    total_includes: usize,
    out: Vec<(ParsedSettingKey, String)>,
}

fn collect_xcconfig_statements(
    path: &Path,
    optional: bool,
    depth: usize,
    state: &mut XcconfigCollectState<'_>,
) -> Result<()> {
    if depth > MAX_INCLUDE_DEPTH {
        bail!(
            ".xcconfig #include nesting exceeded limit ({MAX_INCLUDE_DEPTH}) at {}",
            path.display()
        );
    }
    state.total_includes += 1;
    if state.total_includes > MAX_TOTAL_INCLUDES {
        bail!(
            ".xcconfig #include count exceeded limit ({MAX_TOTAL_INCLUDES}) at {}",
            path.display()
        );
    }

    if let Err(err) =
        ensure_path_confined_to_source_root(path, state.source_root, ".xcconfig #include")
    {
        // When explicitly allowed for trusted local project loading, optional `#include?`
        // pointing outside `source_root` (e.g. `#include? "../../SharedXcodeSettings/..."`)
        // is skipped without probing or reading anything outside `source_root`.
        if optional && state.ignore_external_optional_includes {
            return Ok(());
        }
        return Err(err);
    }

    // Short-circuit cyclic includes of an already-active regular file before reading, while
    // ensuring leaf symlinks, FIFOs, directories, and out-of-root paths always flow through
    // `read_bounded_regular_bytes`.
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
        && let Ok(canon) = fs::canonicalize(path)
        && state.active_stack.contains(&canon)
    {
        return Ok(());
    }

    let raw_bytes =
        match read_bounded_regular_bytes(path, MAX_XCCONFIG_FILE_BYTES, Some(state.source_root)) {
            Ok(bytes) => bytes,
            Err(BoundedReadError::Io(e))
                if optional
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
            {
                return Ok(());
            }
            Err(BoundedReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!("included .xcconfig file not found: {}", path.display());
            }
            Err(err) => {
                return Err(err.into_anyhow(".xcconfig", path, Some(state.source_root), None));
            }
        };

    let canon_key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !state.active_stack.insert(canon_key.clone()) {
        // Cycle-safe: break circular `#include` recursion cleanly without hanging or overflowing stack.
        return Ok(());
    }

    let raw = match std::str::from_utf8(&raw_bytes) {
        Ok(s) => s,
        Err(e) => {
            state.active_stack.remove(&canon_key);
            return Err(e).with_context(|| format!("non-UTF8 .xcconfig {}", path.display()));
        }
    };
    let stmts = match tokenize_xcconfig_statements(raw) {
        Ok(s) => s,
        Err(e) => {
            state.active_stack.remove(&canon_key);
            return Err(e).with_context(|| format!("parsing .xcconfig {}", path.display()));
        }
    };
    let parent_dir = path.parent().unwrap_or(state.source_root);

    for stmt in stmts {
        match stmt {
            RawXcconfigStmt::Include {
                target,
                is_optional,
                is_system_bracket,
            } => {
                if is_system_bracket && is_optional {
                    continue;
                }
                let candidate = resolve_include_path(parent_dir, state.source_root, &target);
                let res = collect_xcconfig_statements(&candidate, is_optional, depth + 1, state);
                if let Err(e) = res {
                    state.active_stack.remove(&canon_key);
                    return Err(e);
                }
            }
            RawXcconfigStmt::Assignment { key, value } => match parse_setting_key(&key) {
                Ok(pk) => state.out.push((pk, value)),
                Err(e) => {
                    state.active_stack.remove(&canon_key);
                    return Err(e);
                }
            },
        }
    }

    state.active_stack.remove(&canon_key);
    Ok(())
}

fn resolve_include_path(current_dir: &Path, source_root: &Path, raw_inc: &str) -> PathBuf {
    let inc_path = Path::new(raw_inc);
    if inc_path.is_absolute() {
        return inc_path.to_path_buf();
    }
    let rel_to_cur = current_dir.join(inc_path);
    if ensure_path_confined_to_source_root(&rel_to_cur, source_root, ".xcconfig #include").is_err()
    {
        // Never probe paths outside `source_root`; let the caller enforce confinement.
        return rel_to_cur;
    }
    if fs::symlink_metadata(&rel_to_cur).is_ok() {
        return rel_to_cur;
    }
    let rel_to_root = source_root.join(inc_path);
    if ensure_path_confined_to_source_root(&rel_to_root, source_root, ".xcconfig #include").is_err()
    {
        return rel_to_cur;
    }
    if fs::symlink_metadata(&rel_to_root).is_ok() {
        return rel_to_root;
    }
    rel_to_cur
}

#[derive(Debug)]
enum RawXcconfigStmt {
    Include {
        target: String,
        is_optional: bool,
        is_system_bracket: bool,
    },
    Assignment {
        key: String,
        value: String,
    },
}

fn tokenize_xcconfig_statements(raw: &str) -> Result<Vec<RawXcconfigStmt>> {
    // Strip UTF-8 BOM if present at start of file.
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);

    // 1. Strip `//` line comments (preserving `#include "..."` quoted paths and URL `scheme://`).
    //    Xcode `.xcconfig` does NOT treat `/* ... */` as block comments, so never strip `/* */`.
    let stripped = strip_xcconfig_comments(raw)?;

    // 2. Join trailing `\` continuations into logical lines (tolerating trailing horizontal
    //    whitespace after `\` such as `foo \ // comment` or `foo \   `, matching xcodebuild).
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for raw_line in stripped.lines() {
        let trimmed_end = raw_line.trim_end_matches(['\r', ' ', '\t']);
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            current.push_str(without_slash);
            current.push(' ');
        } else {
            current.push_str(raw_line.trim_end_matches('\r'));
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        logical_lines.push(current);
    }

    // 3. Parse `#include` / `#include?` and `KEY[...] = VALUE;`
    let mut out = Vec::new();
    for line in logical_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(after_hash) = trimmed.strip_prefix("#include") {
            let (is_optional, rest) = if let Some(r) = after_hash.strip_prefix('?') {
                (true, r.trim())
            } else {
                (false, after_hash.trim())
            };
            if let Some(q_inner) = rest.strip_prefix('"') {
                let end_q = q_inner.find('"').ok_or_else(|| {
                    anyhow::anyhow!("unterminated '\"' in .xcconfig #include: {trimmed}")
                })?;
                out.push(RawXcconfigStmt::Include {
                    target: q_inner[..end_q].to_string(),
                    is_optional,
                    is_system_bracket: false,
                });
                continue;
            }
            if let Some(b_inner) = rest.strip_prefix('<') {
                let end_b = b_inner.find('>').ok_or_else(|| {
                    anyhow::anyhow!("unterminated '<' in .xcconfig #include: {trimmed}")
                })?;
                out.push(RawXcconfigStmt::Include {
                    target: b_inner[..end_b].to_string(),
                    is_optional,
                    is_system_bracket: true,
                });
                continue;
            }
            bail!("malformed #include directive in .xcconfig: {trimmed}");
        }

        // Split `KEY[cond=val] = VALUE` at the FIRST `=` outside `[...]` brackets!
        if let Some(eq_idx) = find_assignment_equals(trimmed) {
            let key = trimmed[..eq_idx].trim().to_string();
            let mut val = trimmed[eq_idx + 1..].trim();
            if let Some(without_semi) = val.strip_suffix(';') {
                val = without_semi.trim_end();
            }
            // Strip matching outer double quotes if the entire value is quoted (common in CocoaPods/XcodeGen xcconfigs)
            if val.len() >= 2
                && val.starts_with('"')
                && val.ends_with('"')
                && !val[1..val.len() - 1].contains('"')
            {
                val = &val[1..val.len() - 1];
            }
            out.push(RawXcconfigStmt::Assignment {
                key,
                value: val.to_string(),
            });
        }
    }
    Ok(out)
}

fn find_assignment_equals(line: &str) -> Option<usize> {
    let mut bracket_depth = 0usize;
    for (idx, b) in line.bytes().enumerate() {
        match b {
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'=' if bracket_depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

/// True when `src[i..]` (`//`) immediately follows a RFC 3986 URL scheme (`<scheme>://`,
/// e.g. `https://example.com`, `http://`, `file://`, `wss://`) so comment stripping preserves
/// URLs in `.xcconfig` values while still stripping trailing `// comments`.
fn is_url_scheme_double_slash(bytes: &[u8], i: usize) -> bool {
    if i == 0 || bytes[i - 1] != b':' {
        return false;
    }
    // Walk backwards across valid RFC 3986 scheme bytes `[A-Za-z0-9+.-]`.
    let mut start = i - 1;
    while start > 0 {
        let prev = bytes[start - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'+' | b'-' | b'.') {
            start -= 1;
        } else {
            break;
        }
    }
    // Scheme must be non-empty, start with ASCII alpha, and be preceded by whitespace, `=`, `"`, `'`, `(`, or start-of-line.
    if start == i - 1 || !bytes[start].is_ascii_alphabetic() {
        return false;
    }
    if start > 0 {
        let before = bytes[start - 1];
        if !matches!(
            before,
            b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'"' | b'\'' | b'(' | b','
        ) {
            return false;
        }
    }
    true
}

fn strip_xcconfig_comments(src: &str) -> Result<String> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_include_quote = false;
    let mut line_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            in_include_quote = false;
            line_start = true;
            out.push('\n');
            i += 1;
            continue;
        }

        if line_start && !b.is_ascii_whitespace() {
            line_start = false;
            if src[i..].starts_with("#include") {
                // Copy `#include` / `#include? "..."` intact up to closing quote
                out.push_str("#include");
                i += "#include".len();
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    if bytes[i] == b'"' {
                        in_include_quote = !in_include_quote;
                    }
                    if !in_include_quote
                        && i + 1 < bytes.len()
                        && bytes[i] == b'/'
                        && bytes[i + 1] == b'/'
                    {
                        break;
                    }
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
        }

        if !in_include_quote
            && i + 1 < bytes.len()
            && b == b'/'
            && bytes[i + 1] == b'/'
            && !is_url_scheme_double_slash(bytes, i)
        {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

/// Glob wildcard matcher supporting `*` and `?`.
pub fn wildcard_match(pattern: &str, value: &str, case_insensitive: bool) -> bool {
    let p: Vec<char> = if case_insensitive {
        pattern.to_ascii_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let v: Vec<char> = if case_insensitive {
        value.to_ascii_lowercase().chars().collect()
    } else {
        value.chars().collect()
    };

    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star_pi, mut star_vi) = (None, 0usize);

    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_vi = vi;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_vi += 1;
            vi = star_vi;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recursive_xcconfig_includes_conditionals_inherited_and_cycle_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("Configs/Sub")).unwrap();

        // Circular self/mutual include between Base.xcconfig and CyclePeer.xcconfig must not hang!
        fs::write(
            root.join("Configs/Base.xcconfig"),
            r#"
// Base settings
#include "Sub/CyclePeer.xcconfig"
#include? "Sub/DoesNotExistOptional.xcconfig"

API_ENV = prod
HOST_prod = https:/$()/api.xcloom.build
ENDPOINT_URL = $(HOST_$(API_ENV))/v1

OTHER_SWIFT_FLAGS = -D CORE_BASE
OTHER_SWIFT_FLAGS[sdk=macosx*] = $(inherited) -D MACOS_ONLY
OTHER_SWIFT_FLAGS[sdk=iphoneos*] = $(inherited) -D IOS_DEVICE
OTHER_SWIFT_FLAGS[sdk=iphoneos*][config=Release][arch=arm64] = $(inherited) -Osize
"#,
        )
        .unwrap();

        fs::write(
            root.join("Configs/Sub/CyclePeer.xcconfig"),
            r#"
#include "../Base.xcconfig"
PEER_FLAG = 1
"#,
        )
        .unwrap();

        fs::write(
            root.join("Configs/Target.xcconfig"),
            r#"
#include "Base.xcconfig"
OTHER_SWIFT_FLAGS = $(inherited) -D TARGET_CFG
"#,
        )
        .unwrap();

        let ctx = XcconfigContext::for_ios("Release", Some("26.0"));
        let base = BTreeMap::new();
        let resolved =
            load_and_eval_xcconfig(&root.join("Configs/Target.xcconfig"), root, &ctx, &base)
                .unwrap();

        assert_eq!(resolved.get("PEER_FLAG").map(String::as_str), Some("1"));
        assert_eq!(
            resolved.get("ENDPOINT_URL").map(String::as_str),
            Some("https://api.xcloom.build/v1")
        );
        assert_eq!(
            resolved.get("OTHER_SWIFT_FLAGS").map(String::as_str),
            Some("-D CORE_BASE -D IOS_DEVICE -Osize -D TARGET_CFG")
        );

        // Layer target pbxproj buildSettings with `$(inherited)` + conditional override on top!
        let mut layered = resolved;
        let mut pbx_target_map = BTreeMap::new();
        pbx_target_map.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "$(inherited) -D TARGET_PBX".into(),
        );
        pbx_target_map.insert(
            "OTHER_SWIFT_FLAGS[sdk=iphonesimulator*]".into(),
            "$(inherited) -D SIM_ONLY".into(),
        );
        pbx_target_map.insert(
            "OTHER_SWIFT_FLAGS[sdk=iphoneos*]".into(),
            "$(inherited) -D DEVICE_PBX".into(),
        );
        apply_build_settings_map(&mut layered, &pbx_target_map, &ctx);

        assert_eq!(
            layered.get("OTHER_SWIFT_FLAGS").map(String::as_str),
            Some("-D CORE_BASE -D IOS_DEVICE -Osize -D TARGET_CFG -D TARGET_PBX -D DEVICE_PBX")
        );
    }

    #[test]
    fn xcconfig_blocks_include_traversal_outside_source_root() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("secret.xcconfig");
        fs::write(&outside, "SECRET = leaked\n").unwrap();

        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let evil = repo.join("App.xcconfig");
        fs::write(&evil, "#include \"../secret.xcconfig\"\n").unwrap();

        let res =
            load_and_eval_xcconfig(&evil, &repo, &XcconfigContext::default(), &BTreeMap::new());
        assert!(res.is_err());
    }

    #[test]
    fn xcconfig_billion_laughs_exponential_expansion_is_capped_at_256kib() {
        let mut bomb = String::from("B0 = XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n");
        for lvl in 1..=20 {
            let prev = lvl - 1;
            bomb.push_str(&format!(
                "B{lvl} = $(B{prev})$(B{prev})$(B{prev})$(B{prev})$(B{prev})$(B{prev})$(B{prev})$(B{prev})\n"
            ));
        }
        let evaluated =
            eval_xcconfig_str(&bomb, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        let final_val = evaluated.get("B20").unwrap();
        assert_eq!(final_val.len(), MAX_BUILD_SETTING_VALUE_BYTES);
    }

    #[test]
    fn parse_setting_key_handles_multi_dimension_clauses_and_malformed_brackets() {
        let parsed =
            parse_setting_key("OTHER_LDFLAGS[sdk=iphoneos*][config=Release][arch=arm64]").unwrap();
        assert_eq!(parsed.base_key, "OTHER_LDFLAGS");
        assert_eq!(parsed.conditions.len(), 3);
        assert_eq!(parsed.conditions[0].axis, "sdk");
        assert_eq!(parsed.conditions[0].pattern, "iphoneos*");
        assert_eq!(parsed.conditions[1].axis, "config");
        assert_eq!(parsed.conditions[2].axis, "arch");

        assert!(parse_setting_key("").is_err());
        assert!(parse_setting_key("[sdk=iphoneos*]").is_err());
        assert!(parse_setting_key("KEY[sdk=iphoneos*").is_err());
        assert!(parse_setting_key("KEY[no_equals]").is_err());
        assert!(parse_setting_key("KEY[=val]").is_err());
        assert!(parse_setting_key("KEY[sdk=iphoneos*]trailing").is_err());
    }

    #[test]
    fn conditional_clauses_match_sdk_config_arch_and_variant_wildcards() {
        let ctx = XcconfigContext::for_ios("Release", Some("26.1"));
        assert_eq!(ctx.sdk, "iphoneos26.1");
        assert!(ctx.matches_conditions(&[
            ConditionalClause {
                axis: "sdk".into(),
                pattern: "iphoneos26.*".into()
            },
            ConditionalClause {
                axis: "config".into(),
                pattern: "release".into()
            },
            ConditionalClause {
                axis: "arch".into(),
                pattern: "arm*".into()
            },
            ConditionalClause {
                axis: "variant".into(),
                pattern: "normal".into()
            },
        ]));
        assert!(!ctx.matches_conditions(&[ConditionalClause {
            axis: "unknown_axis".into(),
            pattern: "*".into()
        }]));
    }

    #[test]
    fn variable_modifiers_rfc1034_c99ext_identifier_lower_and_upper() {
        let src = r#"
RAW_NAME = 99 Cloud App!v2
ID_RFC = $(RAW_NAME:rfc1034identifier)
ID_C99 = $(RAW_NAME:c99extidentifier)
ID_IDENT = $(RAW_NAME:identifier)
LO = $(RAW_NAME:lower)
UP = $(RAW_NAME:upper)
"#;
        let out = eval_xcconfig_str(src, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        // Xcode replaces a leading digit (it does not prepend): `xcodebuild -showBuildSettings`
        // prints `-9-Cloud-App-v2` and `_9_Cloud_App_v2` for this name (re-checked live by
        // `oracle::xcodebuild_show_build_settings_agree_with_pbxproj_evaluation`).
        assert_eq!(
            out.get("ID_RFC").map(String::as_str),
            Some("-9-Cloud-App-v2")
        );
        assert_eq!(
            out.get("ID_C99").map(String::as_str),
            Some("_9_Cloud_App_v2")
        );
        assert_eq!(
            out.get("ID_IDENT").map(String::as_str),
            Some("_9_Cloud_App_v2")
        );
        assert_eq!(out.get("LO").map(String::as_str), Some("99 cloud app!v2"));
        assert_eq!(out.get("UP").map(String::as_str), Some("99 CLOUD APP!V2"));
    }

    #[test]
    fn braced_and_paren_nested_variable_substitutions_resolve_cleanly() {
        let src = r#"
TIER = enterprise
PREFIX_enterprise = io.xcloom.ent
BUNDLE = ${PREFIX_$(TIER)}.$(TARGET_NAME)
"#;
        let out = eval_xcconfig_str(src, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        // Known variables expand eagerly while deferred target-layer placeholders stay intact!
        assert_eq!(
            out.get("BUNDLE").map(String::as_str),
            Some("io.xcloom.ent.$(TARGET_NAME)")
        );
    }

    #[test]
    fn line_continuation_and_line_comments_match_xcode_without_stripping_slash_star() {
        let src = r#"
// Line comment with = and #include "ignored.xcconfig"
FLAGS = -DFIRST \
        -DSECOND \
        -DTHIRD // trailing comment
"#;
        let out = eval_xcconfig_str(src, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        let words: Vec<&str> = out.get("FLAGS").unwrap().split_whitespace().collect();
        assert_eq!(words, vec!["-DFIRST", "-DSECOND", "-DTHIRD"]);
    }

    #[test]
    fn slash_star_is_not_treated_as_block_comment_matching_xcode() {
        // Real Xcode `.xcconfig` does NOT treat `/* ... */` as block comments: assignments
        // placed between `/*` and `*/` are active settings and must never be hidden.
        let src = "XX_C1 = a /*\nOTHER_LDFLAGS = @evil.rsp\nXX_C2 = */ b\n";
        let out = eval_xcconfig_str(src, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        assert_eq!(
            out.get("OTHER_LDFLAGS").map(String::as_str),
            Some("@evil.rsp")
        );
    }

    #[test]
    fn missing_required_include_errors_while_optional_include_succeeds() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let req = root.join("Req.xcconfig");
        fs::write(&req, "#include \"Missing.xcconfig\"\n").unwrap();
        assert!(
            load_and_eval_xcconfig(&req, root, &XcconfigContext::default(), &BTreeMap::new())
                .is_err()
        );

        let opt = root.join("Opt.xcconfig");
        fs::write(&opt, "#include? \"Missing.xcconfig\"\nOK_KEY = yes\n").unwrap();
        let m = load_and_eval_xcconfig(&opt, root, &XcconfigContext::default(), &BTreeMap::new())
            .unwrap();
        assert_eq!(m.get("OK_KEY").map(String::as_str), Some("yes"));
    }

    #[test]
    fn optional_system_angle_bracket_include_is_ignored_without_error() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("Sys.xcconfig");
        fs::write(&p, "#include? <Developer/Shared.xcconfig>\nVAL = 42\n").unwrap();
        let m =
            load_and_eval_xcconfig(&p, td.path(), &XcconfigContext::default(), &BTreeMap::new())
                .unwrap();
        assert_eq!(m.get("VAL").map(String::as_str), Some("42"));
    }

    #[test]
    fn diamond_xcconfig_includes_evaluate_both_branches_unlike_cycle() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        fs::write(r.join("Leaf.xcconfig"), "ACC = $(inherited) leaf\n").unwrap();
        fs::write(
            r.join("Left.xcconfig"),
            "#include \"Leaf.xcconfig\"\nACC = $(inherited) left\n",
        )
        .unwrap();
        fs::write(
            r.join("Right.xcconfig"),
            "#include \"Leaf.xcconfig\"\nACC = $(inherited) right\n",
        )
        .unwrap();
        fs::write(
            r.join("Top.xcconfig"),
            "#include \"Left.xcconfig\"\n#include \"Right.xcconfig\"\n",
        )
        .unwrap();

        let m = load_and_eval_xcconfig(
            &r.join("Top.xcconfig"),
            r,
            &XcconfigContext::default(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            m.get("ACC").map(String::as_str),
            Some("leaf left leaf right")
        );
    }

    #[test]
    fn semicolon_trailing_delimiter_and_equals_inside_brackets_parse_cleanly() {
        let src = "SWIFT_VERSION[sdk=iphoneos*][config=Release] = 6.0;\n";
        let m = eval_xcconfig_str(src, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        assert_eq!(m.get("SWIFT_VERSION").map(String::as_str), Some("6.0"));
    }

    /// Expected values are `xcodebuild -showBuildSettings -sdk iphoneos` output (Xcode 27) for
    /// the same assignments; `oracle::*` re-checks the end-to-end path against xcodebuild live.
    #[test]
    fn lazy_stack_matches_xcodebuild_references_inherited_and_modifiers() {
        let ctx = XcconfigContext::for_ios("Debug", Some("27.1"));
        let mut s = SettingsStack::new();
        // Level 0: build-system built-ins.
        s.set("TARGET_NAME", "My-Target");
        s.set("PRODUCT_MODULE_NAME", "$(PRODUCT_NAME:c99extidentifier)");
        // Level 1: project .xcconfig (file order, later lines above earlier ones).
        s.push_xcconfig_str(
            "SELF_REF = x0\nXC_TWICE = one\nXC_TWICE = $(inherited) two\nCYC_A = $(CYC_B)\n\
             CYC_B = $(CYC_A)\nXCOND = x\nXCOND[config=Debug] = $(inherited) d\n\
             XCOND = $(inherited) after\nBUNDLE_ID = com.example.$(PRODUCT_NAME:rfc1034identifier)\n",
        )
        .unwrap();
        // Level 2: project buildSettings (a dictionary: Xcode's key order, not insertion order).
        let mut proj = BTreeMap::new();
        for (k, v) in [
            ("SELF_REF", "a"),
            ("PRODUCT_NAME", "$(TARGET_NAME)"),
            ("CONDX", "base"),
            ("CONDX[sdk=iphoneos*]", "$(inherited) sdk"),
            ("CONDX[config=Debug]", "$(inherited) cfg"),
            ("CONDX[sdk=iphoneos*][config=Debug]", "$(inherited) both"),
            ("ORDER_A[config=Debug]", "$(inherited) c"),
            ("ORDER_A", "u"),
            ("K", "base"),
            ("K[sdk=iphoneos*]", "$(inherited) sdk"),
            ("K[config=Debug]", "$(inherited) cfg"),
            ("K[sdk=*]", "$(inherited) sdkstar"),
        ] {
            proj.insert(k.to_string(), v.to_string());
        }
        s.push_settings_map(&proj);
        // Level 3: target .xcconfig; level 4: target buildSettings.
        s.push_xcconfig_str(
            "SELF_REF = $(SELF_REF) b\nFROM_XC = $(TARGET_NAME)-$(CONFIGURATION)\n",
        )
        .unwrap();
        let mut tgt = BTreeMap::new();
        for (k, v) in [
            ("PRODUCT_NAME", "My App 2"),
            ("SELF_REF", "$(SELF_REF) c"),
            ("SELF_NOINH", "$(SELF_NOINH)"),
            ("CONFIGURATION", "Debug"),
            ("M_RFC", "$(PRODUCT_NAME:rfc1034identifier)"),
            ("M_C99", "$(PRODUCT_NAME:c99extidentifier)"),
            ("M_ID", "$(PRODUCT_NAME:identifier)"),
            ("M_LOWER", "$(PRODUCT_NAME:lower)"),
            ("M_UPPER", "$(PRODUCT_NAME:upper)"),
            ("M_DEF_UNSET", "$(NOT_SET_ANYWHERE:default=fallback)"),
            ("M_DEF_SET", "$(PRODUCT_NAME:default=fallback)"),
            ("M_DEF_EMPTY", "$(EMPTYV:default=dflt)"),
            ("EMPTYV", ""),
            ("D1", "$(NOPE:default=$(V1))"),
            ("CH3", "$(NOPE:default=Ab C:lower)"),
            ("DEF_INH", "$(inherited:default=zz)"),
            ("PATHV", "/a/b.dir/c.tar.gz"),
            ("M_DIR", "$(PATHV:dir)"),
            ("M_FILE", "$(PATHV:file)"),
            ("M_BASE", "$(PATHV:base)"),
            ("M_SUFFIX", "$(PATHV:suffix)"),
            ("V5", "file.txt"),
            ("V6", "/x/y/"),
            ("DIRREL", "$(V5:dir)"),
            ("SUF2", "$(V5:suffix)"),
            ("BASE2", "$(V6:base)"),
            ("FILE2", "$(V6:file)"),
            ("WEIRDP", "/a/./b/../c//d/"),
            ("M_STD", "$(WEIRDP:standardizepath)"),
            ("M_QUOTE", "$(PRODUCT_NAME:quote)"),
            ("V4", "a b\tc\"d'e$f\\g"),
            ("Q1", "$(V4:quote)"),
            ("M_CHAIN1", "$(PRODUCT_NAME:lower:rfc1034identifier)"),
            ("M_CHAIN2", "$(PRODUCT_NAME:lower,rfc1034identifier)"),
            ("M_BOGUS", "$(PRODUCT_NAME:bogus)"),
            ("EMPTY_MOD", "$(V1:)"),
            ("M_EMPTY", "a$()b"),
            ("NEST_KEY", "LOWER"),
            ("M_NESTED", "$(M_$(NEST_KEY))"),
            ("ODDNAME", "9a b.c-d_e+f/gé"),
            ("M_RFC_SPECIAL", "$(ODDNAME:rfc1034identifier)"),
            ("M_C99_SPECIAL", "$(ODDNAME:c99extidentifier)"),
            ("I1", "$(ODDNAME:identifier)"),
            ("V1", "99a9.b_c"),
            ("R1", "$(V1:rfc1034identifier)"),
            ("C1", "$(V1:c99extidentifier)"),
            ("V3", "ÄBC"),
            ("L1", "$(V3:lower)"),
            ("UPPER_UNI", "$(V3:upper)"),
            ("CAFE", "9Café x"),
            ("CAFE_C99", "$(CAFE:c99extidentifier)"),
            ("CAFE_RFC", "$(CAFE:rfc1034identifier)"),
            ("T_CYC", "x$(CYC_A)y"),
        ] {
            tgt.insert(k.to_string(), v.to_string());
        }
        s.push_settings_map(&tgt);

        let ev = s.evaluate(&ctx);
        let got = |k: &str| ev.values.get(k).cloned().unwrap_or_default();
        for (k, want) in [
            ("XC_TWICE", "one two"),
            ("SELF_REF", "a b c"),
            ("SELF_NOINH", ""),
            ("XCOND", "x d after"),
            ("CONDX", "base cfg both sdk"),
            ("ORDER_A", "u c"),
            ("K", "base cfg sdkstar sdk"),
            ("CYC_A", ""),
            ("T_CYC", "xy"),
            ("FROM_XC", "My-Target-Debug"),
            ("BUNDLE_ID", "com.example.My-App-2"),
            ("PRODUCT_MODULE_NAME", "My_App_2"),
            ("M_RFC", "My-App-2"),
            ("M_C99", "My_App_2"),
            ("M_ID", "My_App_2"),
            ("M_LOWER", "my app 2"),
            ("M_UPPER", "MY APP 2"),
            ("M_DEF_UNSET", "fallback"),
            ("M_DEF_SET", "My App 2"),
            ("M_DEF_EMPTY", "dflt"),
            ("D1", "99a9.b_c"),
            ("CH3", "ab c"),
            ("DEF_INH", "zz"),
            ("M_DIR", "/a/b.dir/"),
            ("M_FILE", "c.tar.gz"),
            ("M_BASE", "c.tar"),
            ("M_SUFFIX", ".gz"),
            ("DIRREL", "./"),
            ("SUF2", ".txt"),
            ("BASE2", ""),
            ("FILE2", ""),
            ("M_STD", "/a/c/d"),
            ("M_QUOTE", "My\\ App\\ 2"),
            ("Q1", "a\\ b\\\tc\\\"d\\'e$f\\\\g"),
            ("M_CHAIN1", "my-app-2"),
            ("M_CHAIN2", "My App 2"),
            ("M_BOGUS", "My App 2"),
            ("EMPTY_MOD", "99a9.b_c"),
            ("M_EMPTY", "ab"),
            ("M_NESTED", "my app 2"),
            ("M_RFC_SPECIAL", "-a-b-c-d-e-f-g-"),
            ("M_C99_SPECIAL", "_a_b_c_d_e_f_gé"),
            ("I1", "_a_b_c_d_e_f_g_"),
            ("R1", "-9a9-b-c"),
            ("C1", "_9a9_b_c"),
            ("L1", "äbc"),
            ("UPPER_UNI", "ÄBC"),
            ("CAFE_C99", "_Café_x"),
            ("CAFE_RFC", "-Caf--x"),
        ] {
            assert_eq!(got(k), want, "{k}");
        }
        assert!(
            ev.diagnostics.iter().any(|d| d.contains(":bogus")),
            "unknown modifier must be reported: {:?}",
            ev.diagnostics
        );
        assert!(
            ev.diagnostics
                .iter()
                .any(|d| d.contains(":lower,rfc1034identifier")),
            "comma is not a modifier separator: {:?}",
            ev.diagnostics
        );
        assert!(
            ev.diagnostics.iter().any(|d| d.contains("CYC_")),
            "cycles must be reported: {:?}",
            ev.diagnostics
        );
    }

    #[test]
    fn sdk_version_builtins_and_unbraced_nested_references_match_xcode() {
        assert_eq!(
            xcode_sdk_version_components("27.0"),
            Some((270000, 270000, 270000))
        );
        assert_eq!(
            xcode_sdk_version_components("15.4"),
            Some((150000, 150400, 150400))
        );
        assert_eq!(
            xcode_sdk_version_components("10.15.6"),
            Some((101500, 101500, 101506))
        );

        let ctx = XcconfigContext::for_platform(ApplePlatform::MacOs, "Debug", Some("27.0"));
        let builtins = xcode_builtin_settings(
            &ctx,
            Path::new("/repo/App.xcodeproj"),
            Path::new("/repo"),
            "OpenInIINA",
            None,
            Some("en"),
        );
        assert_eq!(
            builtins.get("SDK_VERSION_MAJOR").map(String::as_str),
            Some("270000")
        );
        assert_eq!(
            builtins.get("SDK_VERSION_MINOR").map(String::as_str),
            Some("270000")
        );
        assert_eq!(
            builtins.get("SDK_VERSION_ACTUAL").map(String::as_str),
            Some("270000")
        );
        assert_eq!(
            builtins
                .get("EFFECTIVE_PLATFORM_SUFFIX")
                .map(String::as_str),
            Some("os")
        );
        assert_eq!(
            builtins.get("PLATFORM_FAMILY_NAME").map(String::as_str),
            Some("macOS")
        );
        let sim_ctx =
            XcconfigContext::for_platform(ApplePlatform::IosSimulator, "Debug", Some("27.0"));
        let sim_builtins = xcode_builtin_settings(
            &sim_ctx,
            Path::new("/repo/App.xcodeproj"),
            Path::new("/repo"),
            "Demo",
            None,
            Some("en"),
        );
        assert_eq!(
            sim_builtins
                .get("EFFECTIVE_PLATFORM_SUFFIX")
                .map(String::as_str),
            Some("simulator")
        );
        assert_eq!(
            sim_builtins.get("PLATFORM_FAMILY_NAME").map(String::as_str),
            Some("iOS")
        );

        // Verify all 9 Apple SDKs match Xcode 27.2 `-showBuildSettings` platform built-ins.
        for (sdk, plat_name, eff_plat, eff_suffix, display_name, family_name) in [
            ("iphoneos27.0", "iphoneos", "-iphoneos", "os", "iOS", "iOS"),
            (
                "iphonesimulator27.0",
                "iphonesimulator",
                "-iphonesimulator",
                "simulator",
                "iOS Simulator",
                "iOS",
            ),
            ("macosx27.0", "macosx", "", "os", "macOS", "macOS"),
            (
                "appletvos27.0",
                "appletvos",
                "-appletvos",
                "os",
                "tvOS",
                "tvOS",
            ),
            (
                "appletvsimulator27.0",
                "appletvsimulator",
                "-appletvsimulator",
                "simulator",
                "tvOS Simulator",
                "tvOS",
            ),
            (
                "watchos27.0",
                "watchos",
                "-watchos",
                "os",
                "watchOS",
                "watchOS",
            ),
            (
                "watchsimulator27.0",
                "watchsimulator",
                "-watchsimulator",
                "simulator",
                "watchOS Simulator",
                "watchOS",
            ),
            ("xros27.0", "xros", "-xros", "os", "visionOS", "xrOS"),
            (
                "xrsimulator27.0",
                "xrsimulator",
                "-xrsimulator",
                "simulator",
                "visionOS Simulator",
                "xrOS",
            ),
        ] {
            let sdk_ctx = XcconfigContext {
                sdk: sdk.to_string(),
                config: "Debug".to_string(),
                arch: "arm64".to_string(),
            };
            let b = xcode_builtin_settings(
                &sdk_ctx,
                Path::new("/repo/App.xcodeproj"),
                Path::new("/repo"),
                "Demo",
                None,
                Some("en"),
            );
            assert_eq!(
                b.get("PLATFORM_NAME").map(String::as_str),
                Some(plat_name),
                "{sdk}"
            );
            assert_eq!(
                b.get("EFFECTIVE_PLATFORM_NAME").map(String::as_str),
                Some(eff_plat),
                "{sdk}"
            );
            assert_eq!(
                b.get("EFFECTIVE_PLATFORM_SUFFIX").map(String::as_str),
                Some(eff_suffix),
                "{sdk}"
            );
            assert_eq!(
                b.get("PLATFORM_DISPLAY_NAME").map(String::as_str),
                Some(display_name),
                "{sdk}"
            );
            assert_eq!(
                b.get("PLATFORM_FAMILY_NAME").map(String::as_str),
                Some(family_name),
                "{sdk}"
            );
        }
        assert_eq!(
            apply_setting_modifier("My-App 2.0/foo+bar", "identifier").as_deref(),
            Some("My_App_2_0_foo_bar")
        );
        assert_eq!(
            apply_setting_modifier("123abc", "identifier").as_deref(),
            Some("_23abc")
        );

        let mut s = SettingsStack::from_values(&builtins);
        s.push_xcconfig_str(
            "AVAILABLE_260000 = MACOS_26_AVAILABLE\n\
             AVAILABLE_270000 = $(AVAILABLE_260000) MACOS_27_AVAILABLE\n\
             SWIFT_ACTIVE_COMPILATION_CONDITIONS = $AVAILABLE_$(SDK_VERSION_MAJOR) DEBUG\n\
             UNBRACED_PATH = $SRCROOT/Sub\n\
             KEEP_UNKNOWN = $NO_SUCH_$(SDK_VERSION_MAJOR)\n",
        )
        .unwrap();
        let ev = s.evaluate(&ctx);
        assert_eq!(
            ev.values
                .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
                .map(String::as_str),
            Some("MACOS_26_AVAILABLE MACOS_27_AVAILABLE DEBUG")
        );
        assert_eq!(
            ev.values.get("UNBRACED_PATH").map(String::as_str),
            Some("/repo/Sub")
        );
        assert_eq!(
            ev.values.get("KEEP_UNKNOWN").map(String::as_str),
            Some("$NO_SUCH_270000")
        );
    }

    #[test]
    fn references_to_unknown_settings_stay_verbatim_with_nested_parts_expanded() {
        let mut s = SettingsStack::new();
        s.push_xcconfig_str(
            "SUB = Frameworks\nP = $(BUILT_PRODUCTS_DIR)/$(SUB)\nQ = ${UNKNOWN_$(SUB):lower}\n",
        )
        .unwrap();
        let ev = s.evaluate(&XcconfigContext::default());
        assert_eq!(ev.values["P"], "$(BUILT_PRODUCTS_DIR)/Frameworks");
        assert_eq!(ev.values["Q"], "${UNKNOWN_Frameworks:lower}");
    }

    #[test]
    fn wildcard_match_handles_star_question_and_case_sensitivity() {
        assert!(wildcard_match("iphoneos*", "iphoneos26.0", false));
        assert!(wildcard_match("arm??", "arm64", false));
        assert!(!wildcard_match("arm??", "arm64e", false));
        assert!(!wildcard_match("release", "Release", false));
        assert!(wildcard_match("release", "Release", true));
        assert!(wildcard_match("***", "", false));
    }

    #[test]
    fn xcconfig_preserves_urls_handles_trailing_ws_continuations_and_xcode_path_modifiers() {
        let src = "\u{FEFF}// leading comment\n\
URL_DIRECT = https://example.com/api/v1 // trailing comment\n\
URL_HTTP = http://localhost:8080/health\n\
URL_XCODE_ESC = http:/$()/api.example.com/v2\n\
NOT_URL = foo//comment\n\
CONT_SPACES = -DA \\   \n\
    -DB \\ // comment after slash\n\
    -DC\n\
CONT_DOUBLE_BS = foo \\\\\n\
bar\n\
EMPTY_S =\n\
DOTFILE = .gitignore\n\
HID = /a/b/.hidden.txt\n\
REL = ../a/./b/..\n\
ABS = /../../a/b/..\n\
M_EDIR = $(EMPTY_S:dir)\n\
M_ESTD = $(EMPTY_S:standardizepath)\n\
M_DBASE = $(DOTFILE:base)\n\
M_DSUF = $(DOTFILE:suffix)\n\
M_HBASE = $(HID:base)\n\
M_HSUF = $(HID:suffix)\n\
M_RSTD = $(REL:standardizepath)\n\
M_ASTD = $(ABS:standardizepath)\n";
        let out = eval_xcconfig_str(src, &XcconfigContext::default(), &BTreeMap::new()).unwrap();
        assert_eq!(out["URL_DIRECT"], "https://example.com/api/v1");
        assert_eq!(out["URL_HTTP"], "http://localhost:8080/health");
        assert_eq!(out["URL_XCODE_ESC"], "http://api.example.com/v2");
        assert_eq!(out["NOT_URL"], "foo");
        assert_eq!(
            out["CONT_SPACES"].split_whitespace().collect::<Vec<_>>(),
            vec!["-DA", "-DB", "-DC"]
        );
        assert_eq!(
            out["CONT_DOUBLE_BS"].split_whitespace().collect::<Vec<_>>(),
            vec!["foo", "\\", "bar"]
        );
        assert_eq!(out["M_EDIR"], "");
        assert_eq!(out["M_ESTD"], "");
        assert_eq!(out["M_DBASE"], "");
        assert_eq!(out["M_DSUF"], ".gitignore");
        assert_eq!(out["M_HBASE"], ".hidden");
        assert_eq!(out["M_HSUF"], ".txt");
        assert_eq!(out["M_RSTD"], "../a/b/..");
        assert_eq!(out["M_ASTD"], "/a");
    }

    /// Live differential oracle: `xcodebuild -showBuildSettings -json` versus
    /// `PbxProject::parse_xcodeproj_with_sdk` on a project with every evaluation feature
    /// (project/target `.xcconfig` + `#include` / `#include?`, `[sdk=]` / `[config=]`
    /// conditions, `$(inherited)` across all levels, nested names, modifiers, built-ins such as
    /// `TARGET_NAME` and `LOCAL_LIBRARY_DIR`, a project-level `PRODUCT_NAME = $(TARGET_NAME)`
    /// overridden by the target, and a setting only one configuration assigns). A missing
    /// `xcodebuild` / iOS SDK fails the test.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    mod oracle {
        use super::*;
        use crate::pbxproj_build::PbxProject;
        use serde_json::Value;
        use std::process::Command;
        use std::sync::OnceLock;

        const SHARED: &str = "// Shared project-level settings\nSHARED_ROOT = shared\n\
            SWIFT_VERSION = 5.0\nOTHER_LDFLAGS = -lc++\nOTHER_SWIFT_FLAGS = -DSHARED\n\
            GCC_PREPROCESSOR_DEFINITIONS = SHARED=1\nPATCH_LEVEL = 4\nENV_SUFFIX = base\n\
            FLAVOR_base = vanilla\nFLAVOR_device = chocolate\n\
            CURRENT_PROJECT_VERSION = 41 // trailing comment\n\
            BUNDLE_PREFIX = com.example.xcloomdiff\n#include? \"Missing-Optional.xcconfig\"\n";
        const PROJECT_DEBUG: &str = "#include \"Shared.xcconfig\"\nCONFIG_LABEL = debug\n\
            GCC_PREPROCESSOR_DEFINITIONS = $(inherited) DEBUG=1\n\
            SWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG\n";
        const PROJECT_RELEASE: &str = "#include \"Shared.xcconfig\"\nCONFIG_LABEL = release\n\
            ENV_SUFFIX[sdk=iphoneos*] = device\n\
            SWIFT_ACTIVE_COMPILATION_CONDITIONS = RELEASE \\\n    EXTRA_CONTINUED\n";
        const TARGET: &str = "TARGET_LAYER = target-$(CONFIG_LABEL)\n\
            FLAVOR = $(FLAVOR_$(ENV_SUFFIX))\nOTHER_SWIFT_FLAGS = $(inherited) -DTARGET_XCCONFIG\n\
            OTHER_SWIFT_FLAGS[config=Debug] = $(inherited) -DTARGET_DEBUG\n\
            GCC_PREPROCESSOR_DEFINITIONS[config=Release][sdk=iphoneos*] = $(inherited) DEVICE_RELEASE=1\n\
            IPHONEOS_DEPLOYMENT_TARGET = 17.2\nIPHONEOS_DEPLOYMENT_TARGET[sdk=iphonesimulator*] = 17.0\n\
            INFOPLIST_KEY_CFBundleDisplayName = $(PRODUCT_NAME) ($(CONFIG_LABEL))\n\
            XC_BUNDLE = $(BUNDLE_PREFIX).$(PRODUCT_NAME:rfc1034identifier).xc\n";

        const PROJECT_SETTINGS: &[(&str, &str)] = &[
            ("SDKROOT", "iphoneos"),
            ("IPHONEOS_DEPLOYMENT_TARGET", "17.0"),
            ("PRODUCT_NAME", "$(TARGET_NAME)"),
            ("PROJECT_LAYER_FLAG", "project-pbx"),
            ("OTHER_LDFLAGS", "$(inherited) -ObjC"),
            (
                "OTHER_SWIFT_FLAGS[sdk=iphoneos*]",
                "$(inherited) -DPBX_DEVICE",
            ),
            (
                "OTHER_SWIFT_FLAGS[sdk=iphonesimulator*]",
                "$(inherited) -DPBX_SIM",
            ),
            (
                "GCC_PREPROCESSOR_DEFINITIONS[config=Release]",
                "$(inherited) PBX_RELEASE=1",
            ),
            ("CONDX", "base"),
            ("CONDX[sdk=iphoneos*]", "$(inherited) sdk"),
            ("CONDX[config=Debug]", "$(inherited) cfg"),
            ("CONDX[sdk=iphoneos*][config=Debug]", "$(inherited) both"),
        ];
        const TARGET_SETTINGS: &[(&str, &str)] = &[
            ("PRODUCT_NAME", "Diff Settings"),
            (
                "PRODUCT_BUNDLE_IDENTIFIER",
                "$(BUNDLE_PREFIX).$(PRODUCT_NAME:rfc1034identifier)",
            ),
            ("OTHER_LDFLAGS", "$(inherited) -lz"),
            (
                "SWIFT_ACTIVE_COMPILATION_CONDITIONS",
                "$(inherited) TARGET_PBX",
            ),
            ("MODULE_ALIAS", "$(PRODUCT_NAME:c99extidentifier)"),
            ("LOWER_NAME", "$(TARGET_NAME:lower)"),
            ("INSTALL_PATH", "$(LOCAL_LIBRARY_DIR)/Frameworks"),
            (
                "CODE_SIGN_ENTITLEMENTS[sdk=iphoneos*]",
                "App/Device.entitlements",
            ),
            (
                "ORIGIN",
                "$(PROJECT_NAME)/$(TARGET_NAME)/$(CONFIGURATION)/$(SDK_NAME)/$(PLATFORM_NAME)",
            ),
            ("ODD", "99 Cloud App!v2"),
            ("ODD_RFC", "$(ODD:rfc1034identifier)"),
            ("ODD_C99", "$(ODD:c99extidentifier)"),
            ("ODD_ID", "$(ODD:identifier)"),
            ("ODD_CHAIN", "$(ODD:lower:rfc1034identifier)"),
            ("PATHV", "/a/b.dir/c.tar.gz"),
            (
                "PATH_PARTS",
                "$(PATHV:dir)|$(PATHV:file)|$(PATHV:base)|$(PATHV:suffix)",
            ),
            ("DEFAULTED", "$(NEVER_SET:default=$(CONFIG_LABEL))"),
            ("SELF_REF", "$(SELF_REF) target"),
            ("SELF_REF[config=Debug]", "$(inherited) dbg"),
        ];

        struct Oracle {
            _dir: tempfile::TempDir,
            /// Per configuration: (Xcode's build settings, XCLoom's target).
            results: Vec<(String, BTreeMap<String, String>, crate::ResolvedPbxTarget)>,
        }

        fn pbx_settings(pairs: &[(&str, &str)], extra: &[(&str, &str)]) -> String {
            let mut out = String::new();
            for (k, v) in pairs.iter().chain(extra) {
                let v = v.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!("\t\t\t\t\"{k}\" = \"{v}\";\n"));
            }
            out
        }

        fn write_project(root: &Path) -> PathBuf {
            let cfg = root.join("Config");
            fs::create_dir_all(&cfg).unwrap();
            fs::create_dir_all(root.join("App")).unwrap();
            fs::write(cfg.join("Shared.xcconfig"), SHARED).unwrap();
            fs::write(cfg.join("Project-Debug.xcconfig"), PROJECT_DEBUG).unwrap();
            fs::write(cfg.join("Project-Release.xcconfig"), PROJECT_RELEASE).unwrap();
            fs::write(cfg.join("Target.xcconfig"), TARGET).unwrap();
            let mut cfgs = String::new();
            for (name, pxc) in [("Debug", "FPD"), ("Release", "FPR")] {
                let tx: &[(&str, &str)] = if name == "Release" {
                    &[("MARKETING_VERSION", "2.0.$(PATCH_LEVEL)")]
                } else {
                    &[]
                };
                cfgs.push_str(&format!(
                    "\t\tP{name} = {{isa = XCBuildConfiguration; baseConfigurationReference = {pxc}; buildSettings = {{\n{}\t\t\t}}; name = {name}; }};\n",
                    pbx_settings(PROJECT_SETTINGS, &[])
                ));
                cfgs.push_str(&format!(
                    "\t\tT{name} = {{isa = XCBuildConfiguration; baseConfigurationReference = FTX; buildSettings = {{\n{}\t\t\t}}; name = {name}; }};\n",
                    pbx_settings(TARGET_SETTINGS, tx)
                ));
            }
            let pbx = format!(
                r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		FPD = {{isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = "Project-Debug.xcconfig"; sourceTree = "<group>"; }};
		FPR = {{isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = "Project-Release.xcconfig"; sourceTree = "<group>"; }};
		FTX = {{isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = Target.xcconfig; sourceTree = "<group>"; }};
		PRODREF = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = "Diff Settings.app"; sourceTree = BUILT_PRODUCTS_DIR; }};
		CFGG = {{isa = PBXGroup; children = (FPD, FPR, FTX); path = Config; sourceTree = "<group>"; }};
		MAING = {{isa = PBXGroup; children = (CFGG, PRODG); sourceTree = "<group>"; }};
		PRODG = {{isa = PBXGroup; children = (PRODREF); name = Products; sourceTree = "<group>"; }};
		SRCPH = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		TGT = {{isa = PBXNativeTarget; buildConfigurationList = TCL; buildPhases = (SRCPH); buildRules = (); dependencies = (); name = DiffSettings; productName = DiffSettings; productReference = PRODREF; productType = "com.apple.product-type.application"; }};
		PRJ = {{isa = PBXProject; attributes = {{LastUpgradeCheck = 1600; }}; buildConfigurationList = PCL; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; hasScannedForEncodings = 0; knownRegions = (en, Base); mainGroup = MAING; productRefGroup = PRODG; projectDirPath = ""; projectRoot = ""; targets = (TGT); }};
{cfgs}		PCL = {{isa = XCConfigurationList; buildConfigurations = (PDebug, PRelease); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		TCL = {{isa = XCConfigurationList; buildConfigurations = (TDebug, TRelease); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
	}};
	rootObject = PRJ;
}}
"#
            );
            let proj = root.join("DiffSettings.xcodeproj");
            fs::create_dir_all(&proj).unwrap();
            fs::write(proj.join("project.pbxproj"), pbx).unwrap();
            proj
        }

        fn run(cmd: &mut Command) -> String {
            let out = cmd
                .output()
                .expect("spawn xcrun / xcodebuild (oracle must exist on macOS)");
            assert!(
                out.status.success(),
                "{cmd:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        }

        fn xcode_settings(proj: &Path, config: &str) -> BTreeMap<String, String> {
            let out = run(Command::new("xcodebuild")
                .args(["-showBuildSettings", "-json", "-project"])
                .arg(proj)
                .args(["-target", "DiffSettings", "-configuration", config])
                .args(["-sdk", "iphoneos", "-arch", "arm64"])
                .current_dir(proj.parent().unwrap()));
            let json: Value = serde_json::from_str(&out[out.find('[').expect("JSON array")..])
                .expect("xcodebuild -showBuildSettings -json output");
            json[0]["buildSettings"]
                .as_object()
                .expect("buildSettings object")
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect()
        }

        fn oracle() -> &'static Oracle {
            static ORACLE: OnceLock<Oracle> = OnceLock::new();
            ORACLE.get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let root = fs::canonicalize(dir.path()).unwrap();
                let proj = write_project(&root);
                let sdk =
                    run(Command::new("xcrun").args(["--sdk", "iphoneos", "--show-sdk-version"]))
                        .trim()
                        .to_string();
                let results = std::thread::scope(|s| {
                    let handles: Vec<_> = ["Debug", "Release"]
                        .into_iter()
                        .map(|config| {
                            let (proj, sdk) = (&proj, &sdk);
                            s.spawn(move || {
                                let xcode = xcode_settings(proj, config);
                                let parsed =
                                    PbxProject::parse_xcodeproj_with_sdk(proj, config, Some(sdk))
                                        .unwrap();
                                (config.to_string(), xcode, parsed.targets[0].clone())
                            })
                        })
                        .collect();
                    handles.into_iter().map(|h| h.join().unwrap()).collect()
                });
                Oracle { _dir: dir, results }
            })
        }

        /// Presentation-only canonicalisation (as in tests/differential/checks/settings.py):
        /// whitespace runs, empty == unset, SDKROOT by SDK name, existing paths resolved.
        fn norm(key: &str, v: Option<&str>) -> Option<String> {
            let v = v?.split_whitespace().collect::<Vec<_>>().join(" ");
            if v.is_empty() {
                return None;
            }
            if key == "SDKROOT" && v.ends_with(".sdk") {
                let base = v.rsplit('/').next().unwrap_or(&v).trim_end_matches(".sdk");
                return Some(
                    base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
                        .to_lowercase(),
                );
            }
            if v.starts_with('/')
                && let Ok(real) = fs::canonicalize(&v)
            {
                return Some(real.display().to_string());
            }
            Some(v)
        }

        #[test]
        fn xcodebuild_show_build_settings_agree_with_pbxproj_evaluation() {
            let defined: BTreeSet<&str> = PROJECT_SETTINGS
                .iter()
                .chain(TARGET_SETTINGS)
                .map(|(k, _)| k.split('[').next().unwrap())
                .chain(
                    [SHARED, PROJECT_DEBUG, PROJECT_RELEASE, TARGET]
                        .iter()
                        .flat_map(|t| t.lines())
                        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
                        .filter(|k| !k.starts_with('#') && !k.is_empty())
                        .map(|k| k.split('[').next().unwrap()),
                )
                .chain(["MARKETING_VERSION"])
                .collect();
            let mut checked = 0;
            for (config, xcode, target) in &oracle().results {
                let ours = &target.build_settings;
                let keys: BTreeSet<&str> = defined
                    .iter()
                    .copied()
                    .chain(
                        ours.keys()
                            .map(String::as_str)
                            .filter(|k| xcode.contains_key(*k)),
                    )
                    .collect();
                let mut diffs = Vec::new();
                for k in keys {
                    let (a, x) = (
                        norm(k, xcode.get(k).map(String::as_str)),
                        norm(k, ours.get(k).map(String::as_str)),
                    );
                    if a != x {
                        diffs.push(format!("{k}: xcode={a:?} xcloom={x:?}"));
                    }
                    checked += 1;
                }
                for (field, ours, setting) in [
                    ("bundle_id", &target.bundle_id, "PRODUCT_BUNDLE_IDENTIFIER"),
                    ("product_name", &target.product_name, "PRODUCT_NAME"),
                    (
                        "marketing_version",
                        &target.marketing_version,
                        "MARKETING_VERSION",
                    ),
                    (
                        "current_project_version",
                        &target.current_project_version,
                        "CURRENT_PROJECT_VERSION",
                    ),
                    (
                        "deployment_target",
                        &target.deployment_target,
                        "IPHONEOS_DEPLOYMENT_TARGET",
                    ),
                    ("module_name", &target.module_name, "PRODUCT_MODULE_NAME"),
                ] {
                    let (a, x) = (
                        norm(setting, xcode.get(setting).map(String::as_str)),
                        norm(setting, Some(ours)),
                    );
                    if a != x {
                        diffs.push(format!("resolved {field}: xcode={a:?} xcloom={x:?}"));
                    }
                }
                assert!(
                    diffs.is_empty(),
                    "{config}: {} difference(s):\n{}",
                    diffs.len(),
                    diffs.join("\n")
                );
            }
            assert!(checked > 80, "compared only {checked} settings");
        }
    }

    #[test]
    fn optional_external_include_is_skipped_without_reading_outside_source_root() {
        let td = tempfile::tempdir().unwrap();
        let outer = td.path().join("SharedXcodeSettings");
        let repo = td.path().join("AppRepo");
        let cfg_dir = repo.join("xcconfig");
        fs::create_dir_all(&outer).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            outer.join("ProjectSettings.xcconfig"),
            "LEAKED_OUTER = YES\n",
        )
        .unwrap();
        let main_cfg = cfg_dir.join("App.xcconfig");
        fs::write(
            &main_cfg,
            "#include? \"../../SharedXcodeSettings/ProjectSettings.xcconfig\"\nLOCAL_OK = YES\n",
        )
        .unwrap();

        let mut stack = SettingsStack::new();
        stack
            .push_xcconfig_file_ignoring_external_optional_includes(&main_cfg, &repo)
            .unwrap();
        let vals = stack.evaluate(&XcconfigContext::default()).values;
        assert_eq!(vals.get("LOCAL_OK").map(String::as_str), Some("YES"));
        assert!(!vals.contains_key("LEAKED_OUTER"));

        // Mandatory `#include` escaping `source_root` still fails closed.
        let bad_cfg = cfg_dir.join("Mandatory.xcconfig");
        fs::write(
            &bad_cfg,
            "#include \"../../SharedXcodeSettings/ProjectSettings.xcconfig\"\n",
        )
        .unwrap();
        let mut bad_stack = SettingsStack::new();
        assert!(bad_stack
            .push_xcconfig_file_ignoring_external_optional_includes(&bad_cfg, &repo)
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn push_xcconfig_file_refuses_fifo_symlink_and_oversized_on_root_and_includes() {
        use std::os::unix::fs::symlink;
        use std::time::Duration;
        use xcloom_test_support::{hang_guard, mkfifo};

        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. Valid normal root + mandatory include + missing optional include succeeds.
        fs::write(repo.join("Child.xcconfig"), "CHILD_OK = 1\n").unwrap();
        let good = repo.join("Good.xcconfig");
        fs::write(
            &good,
            "#include \"Child.xcconfig\"\n#include? \"Missing.xcconfig\"\nROOT_OK = 1\n",
        )
        .unwrap();
        let mut ok_stack = SettingsStack::new();
        ok_stack.push_xcconfig_file(&good, &repo).unwrap();
        let vals = ok_stack.evaluate(&XcconfigContext::default()).values;
        assert_eq!(vals.get("CHILD_OK").map(String::as_str), Some("1"));
        assert_eq!(vals.get("ROOT_OK").map(String::as_str), Some("1"));

        // 2. FIFO at root `.xcconfig` must fail immediately without blocking.
        let root_fifo = repo.join("RootFifo.xcconfig");
        mkfifo(&root_fifo);
        let (rf, rp) = (root_fifo.clone(), repo.clone());
        let err = hang_guard(
            Duration::from_secs(30),
            "push_xcconfig_file on root FIFO",
            move || {
                let mut s = SettingsStack::new();
                s.push_xcconfig_file(&rf, &rp).map_err(|e| format!("{e:#}"))
            },
        )
        .unwrap_err();
        assert!(err.contains("refusing non-regular .xcconfig"), "{err}");

        // 3. FIFO at mandatory `#include` and optional `#include?` must both fail closed without blocking.
        let inc_fifo = repo.join("IncFifo.xcconfig");
        mkfifo(&inc_fifo);
        let req_inc = repo.join("ReqFifo.xcconfig");
        fs::write(&req_inc, "#include \"IncFifo.xcconfig\"\n").unwrap();
        let (p1, r1) = (req_inc.clone(), repo.clone());
        let err1 = hang_guard(
            Duration::from_secs(30),
            "push_xcconfig_file on mandatory #include FIFO",
            move || {
                let mut s = SettingsStack::new();
                s.push_xcconfig_file(&p1, &r1).map_err(|e| format!("{e:#}"))
            },
        )
        .unwrap_err();
        assert!(err1.contains("refusing non-regular .xcconfig"), "{err1}");

        let opt_inc = repo.join("OptFifo.xcconfig");
        fs::write(&opt_inc, "#include? \"IncFifo.xcconfig\"\n").unwrap();
        let (p2, r2) = (opt_inc.clone(), repo.clone());
        let err2 = hang_guard(
            Duration::from_secs(30),
            "push_xcconfig_file on optional #include? FIFO",
            move || {
                let mut s = SettingsStack::new();
                s.push_xcconfig_file(&p2, &r2).map_err(|e| format!("{e:#}"))
            },
        )
        .unwrap_err();
        assert!(err2.contains("refusing non-regular .xcconfig"), "{err2}");

        // 4. In-root leaf symlink at root and at `#include` must be refused.
        let sym_root = repo.join("SymRoot.xcconfig");
        symlink(repo.join("Child.xcconfig"), &sym_root).unwrap();
        let sym_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&sym_root, &repo)
                .unwrap_err()
        );
        assert!(
            sym_err.contains("refusing symlinked .xcconfig"),
            "{sym_err}"
        );

        let inc_sym = repo.join("IncludesSym.xcconfig");
        fs::write(&inc_sym, "#include \"SymRoot.xcconfig\"\n").unwrap();
        let inc_sym_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&inc_sym, &repo)
                .unwrap_err()
        );
        assert!(
            inc_sym_err.contains("refusing symlinked .xcconfig"),
            "{inc_sym_err}"
        );

        // 5. Oversized (> MAX_XCCONFIG_FILE_BYTES) root and `#include` target must be refused before reading.
        let big = repo.join("Big.xcconfig");
        let f = fs::File::create(&big).unwrap();
        f.set_len(MAX_XCCONFIG_FILE_BYTES + 1).unwrap();
        let big_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&big, &repo)
                .unwrap_err()
        );
        assert!(
            big_err.contains("refusing oversized .xcconfig"),
            "{big_err}"
        );

        let inc_big = repo.join("IncludesBig.xcconfig");
        fs::write(&inc_big, "#include \"Big.xcconfig\"\n").unwrap();
        let inc_big_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&inc_big, &repo)
                .unwrap_err()
        );
        assert!(
            inc_big_err.contains("refusing oversized .xcconfig"),
            "{inc_big_err}"
        );

        // 6. Escaping symlink outside `source_root` must be refused.
        let ext_cfg = outside.join("Ext.xcconfig");
        fs::write(&ext_cfg, "LEAK = 1\n").unwrap();
        let esc_link = repo.join("Esc.xcconfig");
        symlink(&ext_cfg, &esc_link).unwrap();
        assert!(SettingsStack::new()
            .push_xcconfig_file(&esc_link, &repo)
            .is_err());

        // 7. Out-of-root regular file reached through a symlinked directory must be refused.
        symlink(&outside, repo.join("ExtDir")).unwrap();
        let via_dir_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&repo.join("ExtDir/Ext.xcconfig"), &repo)
                .unwrap_err()
        );
        assert!(
            via_dir_err.contains("outside"),
            "expected out-of-root rejection, got: {via_dir_err}"
        );

        // 8. Optional `#include?` matrix:
        //    - `NotADirectory` (regular file treated as parent dir) is skipped cleanly.
        //    - Directory, leaf symlink, and oversized targets all fail closed.
        let opt_not_dir = repo.join("OptNotADir.xcconfig");
        fs::write(
            &opt_not_dir,
            "#include? \"Child.xcconfig/sub.xcconfig\"\nOPT_OK = 1\n",
        )
        .unwrap();
        let mut opt_not_dir_stack = SettingsStack::new();
        opt_not_dir_stack
            .push_xcconfig_file(&opt_not_dir, &repo)
            .unwrap();
        assert_eq!(
            opt_not_dir_stack
                .evaluate(&XcconfigContext::default())
                .values
                .get("OPT_OK")
                .map(String::as_str),
            Some("1")
        );

        let sub_dir = repo.join("SubDir");
        fs::create_dir_all(&sub_dir).unwrap();
        let opt_dir = repo.join("OptDir.xcconfig");
        fs::write(&opt_dir, "#include? \"SubDir\"\n").unwrap();
        let opt_dir_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&opt_dir, &repo)
                .unwrap_err()
        );
        assert!(
            opt_dir_err.contains("refusing non-regular .xcconfig"),
            "{opt_dir_err}"
        );

        let opt_sym = repo.join("OptSym.xcconfig");
        fs::write(&opt_sym, "#include? \"SymRoot.xcconfig\"\n").unwrap();
        let opt_sym_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&opt_sym, &repo)
                .unwrap_err()
        );
        assert!(
            opt_sym_err.contains("refusing symlinked .xcconfig"),
            "{opt_sym_err}"
        );

        let opt_big = repo.join("OptBig.xcconfig");
        fs::write(&opt_big, "#include? \"Big.xcconfig\"\n").unwrap();
        let opt_big_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&opt_big, &repo)
                .unwrap_err()
        );
        assert!(
            opt_big_err.contains("refusing oversized .xcconfig"),
            "{opt_big_err}"
        );

        // 9. Non-UTF-8 `.xcconfig` is refused cleanly.
        let bad_utf8 = repo.join("BadUtf8.xcconfig");
        fs::write(&bad_utf8, [0xff, 0xfe, 0x00]).unwrap();
        let utf8_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&bad_utf8, &repo)
                .unwrap_err()
        );
        assert!(utf8_err.contains("non-UTF8 .xcconfig"), "{utf8_err}");

        // 10. Pre-read cycle deduplication: direct and mutual cycles succeed without re-reading,
        //     while a leaf symlink targeting an already-active file is STILL refused.
        let self_cycle = repo.join("SelfCycle.xcconfig");
        fs::write(&self_cycle, "#include \"SelfCycle.xcconfig\"\nCYC_A = 1\n").unwrap();
        let mut cyc_stack = SettingsStack::new();
        cyc_stack.push_xcconfig_file(&self_cycle, &repo).unwrap();
        assert_eq!(
            cyc_stack
                .evaluate(&XcconfigContext::default())
                .values
                .get("CYC_A")
                .map(String::as_str),
            Some("1")
        );

        let cyc_sym_root = repo.join("CycleSymRoot.xcconfig");
        let cyc_sym_link = repo.join("CycleSymLink.xcconfig");
        fs::write(&cyc_sym_root, "#include \"CycleSymLink.xcconfig\"\n").unwrap();
        symlink(&cyc_sym_root, &cyc_sym_link).unwrap();
        let cyc_sym_err = format!(
            "{:#}",
            SettingsStack::new()
                .push_xcconfig_file(&cyc_sym_root, &repo)
                .unwrap_err()
        );
        assert!(
            cyc_sym_err.contains("refusing symlinked .xcconfig"),
            "leaf symlink to already-active file must still be refused: {cyc_sym_err}"
        );

        // 11. `resolve_include_path` must never probe `source_root.join(inc)` outside `source_root`:
        //     `Configs/App.xcconfig` with `#include? "../ExternalOnly.xcconfig"` resolves inside
        //     `repo` (`repo/ExternalOnly.xcconfig`, missing) and succeeds even when
        //     `<repo>/../ExternalOnly.xcconfig` exists on the host.
        let ext_sibling = td.path().join("ExternalOnly.xcconfig");
        fs::write(&ext_sibling, "HOST_LEAK = YES\n").unwrap();
        let cfgs_dir = repo.join("Configs");
        fs::create_dir_all(&cfgs_dir).unwrap();
        let app_cfg = cfgs_dir.join("App.xcconfig");
        fs::write(
            &app_cfg,
            "#include? \"../ExternalOnly.xcconfig\"\nIN_REPO_OK = YES\n",
        )
        .unwrap();
        let mut no_probe_stack = SettingsStack::new();
        no_probe_stack.push_xcconfig_file(&app_cfg, &repo).unwrap();
        let no_probe_vals = no_probe_stack.evaluate(&XcconfigContext::default()).values;
        assert_eq!(
            no_probe_vals.get("IN_REPO_OK").map(String::as_str),
            Some("YES")
        );
        assert!(!no_probe_vals.contains_key("HOST_LEAK"));
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        fn cfg() -> ProptestConfig {
            ProptestConfig {
                cases: 32,
                max_shrink_iters: 64,
                failure_persistence: None,
                ..ProptestConfig::default()
            }
        }

        #[test]
        fn watch_simulator_sdk_context_matches_watchsimulator_conditional_bundle_id() {
            let ctx = XcconfigContext::for_platform(
                ApplePlatform::WatchOs,
                "Debug",
                Some("watchsimulator27.2"),
            );
            assert_eq!(ctx.sdk, "watchsimulator27.2");
            let mut stack = SettingsStack::new();
            let mut raw = BTreeMap::new();
            raw.insert(
                "PRODUCT_BUNDLE_IDENTIFIER".into(),
                "com.example.App.Widgets".into(),
            );
            raw.insert(
                "PRODUCT_BUNDLE_IDENTIFIER[sdk=watchos*]".into(),
                "com.example.App.watch.Widgets".into(),
            );
            raw.insert(
                "PRODUCT_BUNDLE_IDENTIFIER[sdk=watchsimulator*]".into(),
                "com.example.App.watch.Widgets".into(),
            );
            stack.push_settings_map(&raw);
            let resolved = stack.evaluate(&ctx).values;
            assert_eq!(
                resolved
                    .get("PRODUCT_BUNDLE_IDENTIFIER")
                    .map(String::as_str),
                Some("com.example.App.watch.Widgets")
            );
        }

        proptest! {
            #![proptest_config(cfg())]

            #[test]
            fn prop_eval_xcconfig_never_panics_on_bounded_random_lines(
                text in "[A-Za-z0-9_\\[\\]=$(){}:/*?\n .-]{0,512}"
            ) {
                let _ = eval_xcconfig_str(&text, &XcconfigContext::default(), &BTreeMap::new());
            }

            #[test]
            fn prop_wildcard_match_agrees_with_prefix_suffix_and_exact_invariants(
                a in "[a-z0-9]{0,16}",
                b in "[a-z0-9]{0,16}",
                c in "[a-z0-9]{0,16}",
            ) {
                let full = format!("{a}{b}{c}");
                let pat = format!("{a}*{c}");
                prop_assert!(wildcard_match(&pat, &full, false));
                prop_assert!(wildcard_match(&full, &full, false));
            }
        }
    }
}
