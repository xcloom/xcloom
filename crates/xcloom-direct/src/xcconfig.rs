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
        // Xcode's `INFOPLIST_KEY_*` settings are `Type = String`, not `StringList`: quoted
        // leading/trailing whitespace from `project.pbxproj` (such as usage descriptions ending
        // in `"Photos. "`) is written verbatim into the generated `Info.plist`.
        let v = if name.starts_with("INFOPLIST_KEY_") {
            v
        } else {
            v.trim().to_string()
        };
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
#[path = "xcconfig_tests.rs"]
mod tests;
