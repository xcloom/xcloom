//! Pure, zero-I/O Layer A `.xcspec` rule-closure flag evaluator.
//!
//! Evaluates hash-certified option rules loaded from the active Xcode's `.xcspec` files (see
//! [`super::xcspec::CertifiedRuleSet`]) into deterministic compiler/tool command-line arguments:
//!
//! - Validates `Type` (`Boolean`/`bool`, `Enumeration`, `String`, `StringList`; path types are
//!   rejected so path confinement and header/resource hashing stay in dedicated owners).
//! - Rejects options with `SetValueInEnvironmentVariable` (not pure command-line flags).
//! - Evaluates `FileTypes`, `Architectures`, `Condition`, and `CommandLineCondition` using Kleene
//!   three-valued logic ([`super::condition::evaluate_condition`]), failing closed on `Unknown`.
//! - Expands `DefaultValue` transitively through the certified `helpers` and `externals` closure
//!   (including nested `$(PREFIX_$(VAR))` and `:default=...` modifiers).
//! - Applies the refined `AdditionalLinkerArgs` admission rule: an option whose spec declares
//!   `AdditionalLinkerArgs` is admitted ONLY when the selected effective value's linker args
//!   evaluate to empty (e.g., `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = NO` or
//!   `compiler-default` passes, while `YES` with non-empty linker args fails closed).
//! - Orders multi-option batches deterministically by Xcode spec declaration order refined by
//!   hash-certified `AppearsAfter` dependencies.

use super::condition::{evaluate_condition, TriBool};
use super::xcspec::{
    flatten_spec_value, CertifiedRuleSet, ParsedRuleStore, SpecValue, StoredOptionDef,
    StoredOptionEntry,
};
use crate::pbxproj_build::{setting_values, SourceLanguage};
use std::collections::{BTreeMap, BTreeSet};

const MAX_MACRO_DEPTH: usize = 16;
const MAX_MACRO_EXPANSIONS: usize = 128;

/// Canonical relative order of admitted Layer A `Clang.xcspec` options (matching Xcode 27.2
/// declaration order refined by certified `AppearsAfter` edges). Shared across `clang_settings`,
/// `rule_eval`, and disk-cache self-verification (`live.rs`) so relative order is certified
/// without making `rule_hash` brittle to unrelated Xcode option insertions.
pub(crate) const CLANG_LAYER_A_CANONICAL_ORDER: &[&str] = &[
    "CLANG_MODULES_AUTOLINK",
    "GCC_CHAR_IS_UNSIGNED_CHAR",
    "GCC_ENABLE_ASM_KEYWORD",
    "GCC_ENABLE_BUILTIN_FUNCTIONS",
    "CLANG_CXX_STANDARD_LIBRARY_HARDENING",
    "GCC_SHORT_ENUMS",
    "CLANG_ENABLE_CPP_STATIC_DESTRUCTORS",
    "GCC_REUSE_STRINGS",
    "CLANG_TRIVIAL_AUTO_VAR_INIT",
    "GCC_ENABLE_EXCEPTIONS",
    "GCC_ENABLE_OBJC_EXCEPTIONS",
    "CLANG_ENABLE_OBJC_ARC_EXCEPTIONS",
    "GCC_UNROLL_LOOPS",
    "GCC_FAST_MATH",
    "GCC_STRICT_ALIASING",
    "GCC_SYMBOLS_PRIVATE_EXTERN",
    "GCC_INLINES_ARE_PRIVATE_EXTERN",
    "GCC_THREADSAFE_STATICS",
    "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT",
    "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT",
    "CLANG_OMIT_FRAME_POINTERS",
];

/// Canonical relative order of admitted Layer A `AssetCatalogCompiler.xcspec` and
/// `watchOSShared.xcspec` options.
pub(crate) const ACTOOL_LAYER_A_CANONICAL_ORDER: &[&str] = &[
    "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
    "ASSETCATALOG_OTHER_FLAGS",
    "ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT",
    "ASSETCATALOG_COMPILER_COMPRESS_PNGS",
    "ASSETCATALOG_COMPILER_INCLUDE_STICKER_CONTENT",
    "ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE",
    "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
    "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX",
    "ASSETCATALOG_COMPILER_COMPLICATION_NAME",
];

/// Canonical relative order of admitted Layer A `Swift.xcspec` options.
pub(crate) const SWIFT_LAYER_A_CANONICAL_ORDER: &[&str] =
    &["SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING"];

/// All certified Layer A option groups whose pairwise relative order is verified on disk-cache
/// reloads and during Layer A evaluation.
pub(crate) const CERTIFIED_LAYER_A_ORDER_GROUPS: &[&[&str]] = &[
    CLANG_LAYER_A_CANONICAL_ORDER,
    ACTOOL_LAYER_A_CANONICAL_ORDER,
    SWIFT_LAYER_A_CANONICAL_ORDER,
];

/// Evaluation context for one or more Layer A `.xcspec` option rules.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    pub tool: &'a str,
    pub settings: &'a BTreeMap<String, String>,
    /// Xcode UTI file type of the source being compiled (e.g. `"sourcecode.c.c"`,
    /// `"sourcecode.cpp.cpp"`, `"sourcecode.c.objc"`, `"sourcecode.cpp.objcpp"`), when applicable.
    pub file_type: Option<&'a str>,
    /// Target architecture (e.g. `"arm64"`), when applicable.
    pub arch: Option<&'a str>,
    /// Tool-computed bindings overlaid on `settings` (e.g. `CLANG_ENABLE_MODULES`,
    /// `LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS`, `PLATFORM_NAME`).
    pub extra_bindings: &'a [(&'a str, &'a str)],
    /// When `true`, skip `FileTypes`/`Architectures`/`Condition` short-circuits so preflight
    /// validation still catches malformed values and non-empty `AdditionalLinkerArgs`.
    pub validate_all_targets: bool,
}

/// Output of evaluating one certified Layer A `.xcspec` option rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedOption {
    pub effective_value: String,
    pub args: Vec<String>,
}

/// Reason a Layer A `.xcspec` option rule could not be evaluated purely into tool flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerAReject {
    UncertifiedOption,
    WrongTool { expected: String, actual: String },
    ConflictingDefinitions,
    SetsEnvironmentVariable,
    UnsupportedOptionType(String),
    UnknownCondition(String),
    UnresolvedMacro(String),
    InvalidValue(String),
    NonEmptyAdditionalLinkerArgs { value: String, args: Vec<String> },
    UnsupportedFlagTemplate(String),
    MissingFileTypeContext,
    MissingArchContext,
    AppearsAfterCycle,
    RelativeOrderDrift,
}

impl LayerAReject {
    /// Human-readable setting value description suitable for preflight `(setting, value)` issues.
    pub fn issue_value(&self) -> String {
        match self {
            Self::InvalidValue(v) | Self::UnresolvedMacro(v) => v.clone(),
            Self::NonEmptyAdditionalLinkerArgs { value, .. } => value.clone(),
            Self::UncertifiedOption => "<uncertified xcspec rule>".to_string(),
            Self::WrongTool { expected, actual } => {
                format!("<tool mismatch: expected {expected}, got {actual}>")
            }
            Self::ConflictingDefinitions => "<conflicting xcspec definitions>".to_string(),
            Self::SetsEnvironmentVariable => "<sets tool environment variable>".to_string(),
            Self::UnsupportedOptionType(t) => format!("<unsupported xcspec type {t}>"),
            Self::UnknownCondition(c) => format!("<unknown condition: {c}>"),
            Self::UnsupportedFlagTemplate(t) => format!("<unsupported flag template: {t}>"),
            Self::MissingFileTypeContext => "<missing file type context>".to_string(),
            Self::MissingArchContext => "<missing arch context>".to_string(),
            Self::AppearsAfterCycle => "<AppearsAfter cycle>".to_string(),
            Self::RelativeOrderDrift => "<relative option order drift>".to_string(),
        }
    }
}

fn order_option_entries_with_appears_after<'a>(
    entries: &BTreeMap<String, StoredOptionEntry>,
    names: &[&'a str],
) -> Result<Vec<&'a str>, LayerAReject> {
    let idx_by_name: BTreeMap<&str, usize> =
        names.iter().enumerate().map(|(i, &n)| (n, i)).collect();
    let spec_order = |n: &str| -> u32 {
        entries
            .get(n)
            .and_then(|e| e.defs.first())
            .map(|d| d.spec_order)
            .unwrap_or(u32::MAX)
    };

    let mut indegree: Vec<usize> = vec![0; names.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); names.len()];
    for (idx, &name) in names.iter().enumerate() {
        // Walk `AppearsAfter` transitively through `entries` so an intermediate option outside
        // `names` (`B -> MID -> A`) still enforces `A -> B` and cycles in the chain fail closed.
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        visited.insert(name);
        let mut cursor = entries.get(name).and_then(|e| e.appears_after());
        while let Some(after) = cursor {
            if !visited.insert(after) {
                return Err(LayerAReject::AppearsAfterCycle);
            }
            if let Some(&pred_idx) = idx_by_name.get(after) {
                dependents[pred_idx].push(idx);
                indegree[idx] += 1;
                break;
            }
            cursor = entries.get(after).and_then(|e| e.appears_after());
        }
    }

    let mut ready: BTreeSet<(u32, usize)> = BTreeSet::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            ready.insert((spec_order(names[idx]), idx));
        }
    }

    let mut ordered = Vec::with_capacity(names.len());
    while let Some((_, idx)) = ready.pop_first() {
        ordered.push(names[idx]);
        for &dep in &dependents[idx] {
            indegree[dep] -= 1;
            if indegree[dep] == 0 {
                ready.insert((spec_order(names[dep]), dep));
            }
        }
    }
    if ordered.len() != names.len() {
        return Err(LayerAReject::AppearsAfterCycle);
    }
    Ok(ordered)
}

/// Order `names` deterministically by spec declaration order refined by hash-certified
/// `AppearsAfter` edges. Fails closed with [`LayerAReject::AppearsAfterCycle`] on any cycle.
pub fn order_options_with_appears_after<'a>(
    rules: &CertifiedRuleSet,
    names: &[&'a str],
) -> Result<Vec<&'a str>, LayerAReject> {
    order_option_entries_with_appears_after(&rules.options, names)
}

/// Verify that `order_options_with_appears_after(rules, canonical_order)` produces the exact
/// compiled-in `canonical_order` (relative order across certified Layer A options) AND that no
/// two options of the same tool share an identical `spec_order`. Fails closed with
/// [`LayerAReject::RelativeOrderDrift`] on any reordering or cache tampering of relative order,
/// while staying completely immune to unrelated option insertions elsewhere in `.xcspec`.
pub fn verify_batch_relative_order<'a>(
    rules: &CertifiedRuleSet,
    canonical_order: &[&'a str],
) -> Result<Vec<&'a str>, LayerAReject> {
    if has_duplicate_tool_spec_orders(&rules.options, canonical_order) {
        return Err(LayerAReject::RelativeOrderDrift);
    }
    let ordered = order_options_with_appears_after(rules, canonical_order)?;
    if ordered != canonical_order {
        return Err(LayerAReject::RelativeOrderDrift);
    }
    Ok(ordered)
}

fn has_duplicate_tool_spec_orders(
    entries: &BTreeMap<String, StoredOptionEntry>,
    names: &[&str],
) -> bool {
    let mut seen: BTreeSet<(&str, u32)> = BTreeSet::new();
    for &name in names {
        if let Some(first) = entries.get(name).and_then(|e| e.defs.first())
            && !seen.insert((first.source.as_str(), first.spec_order))
        {
            return true;
        }
    }
    false
}

/// Self-verify that a disk-cached [`ParsedRuleStore`] preserves the compiled-in canonical
/// relative order for every [`CERTIFIED_LAYER_A_ORDER_GROUPS`] subset whose options are present
/// without drift, and contains no duplicate `(tool, spec_order)` collisions across stored options.
///
/// Immune to unrelated option insertions in future Xcode versions (which shift absolute
/// `spec_order` monotonically without changing relative order), while catching cache tampering
/// that swaps or collides relative `spec_order` between certified Layer A options.
pub(crate) fn verify_store_layer_a_relative_orders(
    store: &ParsedRuleStore,
    drifted_names: &BTreeSet<&str>,
) -> bool {
    let mut all_tool_orders: BTreeSet<(&str, u32)> = BTreeSet::new();
    for entry in store.options.values() {
        let Some(first) = entry.defs.first() else {
            return false;
        };
        if !all_tool_orders.insert((first.source.as_str(), first.spec_order)) {
            return false;
        }
    }
    for &group in CERTIFIED_LAYER_A_ORDER_GROUPS {
        let present: Vec<&str> = group
            .iter()
            .copied()
            .filter(|name| !drifted_names.contains(name) && store.options.contains_key(*name))
            .collect();
        if present.len() >= 2 {
            let Ok(ordered) = order_option_entries_with_appears_after(&store.options, &present)
            else {
                return false;
            };
            if ordered != present {
                return false;
            }
        }
    }
    true
}

/// Evaluate a batch of certified Layer A options in certified `AppearsAfter` order and return
/// their concatenated command-line arguments.
pub fn evaluate_option_batch(
    rules: &CertifiedRuleSet,
    names: &[&str],
    ctx: &EvalContext<'_>,
) -> Result<Vec<String>, (String, LayerAReject)> {
    let ordered = order_options_with_appears_after(rules, names)
        .map_err(|e| (names.first().copied().unwrap_or("").to_string(), e))?;
    let mut out = Vec::new();
    for name in ordered {
        let ev = evaluate_option_rule(rules, name, ctx).map_err(|e| (name.to_string(), e))?;
        out.extend(ev.args);
    }
    Ok(out)
}

/// Evaluate a single hash-certified Layer A `.xcspec` option rule under `ctx`.
pub fn evaluate_option_rule(
    rules: &CertifiedRuleSet,
    opt_name: &str,
    ctx: &EvalContext<'_>,
) -> Result<EvaluatedOption, LayerAReject> {
    let entry = rules.get(opt_name).ok_or(LayerAReject::UncertifiedOption)?;
    if entry.tool != ctx.tool {
        return Err(LayerAReject::WrongTool {
            expected: ctx.tool.to_string(),
            actual: entry.tool.clone(),
        });
    }
    let def = select_single_def(&entry.defs, ctx.tool)?;
    let dict = &def.dict;

    if dict.contains_key("SetValueInEnvironmentVariable") {
        return Err(LayerAReject::SetsEnvironmentVariable);
    }

    let opt_type = dict
        .get("Type")
        .and_then(SpecValue::as_str)
        .unwrap_or("String");
    let opt_type_lc = opt_type.to_ascii_lowercase();
    if !matches!(
        opt_type_lc.as_str(),
        "boolean" | "bool" | "enumeration" | "string" | "stringlist"
    ) {
        return Err(LayerAReject::UnsupportedOptionType(opt_type.to_string()));
    }

    // Check `Architectures`, `FileTypes`, `Condition`, and `CommandLineCondition`.
    // In `validate_all_targets` (preflight) mode we still evaluate `Condition` /
    // `CommandLineCondition` so `TriBool::Unknown` fails closed in preflight instead of passing
    // preflight and silently dropping flags at compile time, while `TriBool::False` still lets
    // value / `AdditionalLinkerArgs` validation run unconditionally.
    let mut active = true;
    if !ctx.validate_all_targets {
        if let Some(archs) = dict.get("Architectures").and_then(SpecValue::as_array)
            && !archs.is_empty()
        {
            let cur_arch = ctx.arch.ok_or(LayerAReject::MissingArchContext)?;
            if !archs.iter().any(|a| a.as_str() == Some(cur_arch)) {
                active = false;
            }
        }
        if active
            && let Some(fts) = dict.get("FileTypes").and_then(SpecValue::as_array)
            && !fts.is_empty()
        {
            let cur_ft = ctx.file_type.ok_or(LayerAReject::MissingFileTypeContext)?;
            if !fts.iter().any(|f| f.as_str() == Some(cur_ft)) {
                active = false;
            }
        }
    }
    if active || ctx.validate_all_targets {
        for cond_key in ["Condition", "CommandLineCondition"] {
            if let Some(cond) = dict
                .get(cond_key)
                .and_then(SpecValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match eval_rule_condition(cond, rules, ctx) {
                    TriBool::True => {}
                    TriBool::False => {
                        if !ctx.validate_all_targets {
                            active = false;
                            break;
                        }
                    }
                    TriBool::Unknown => {
                        return Err(LayerAReject::UnknownCondition(cond.to_string()));
                    }
                }
            }
        }
    }

    // Resolve and validate effective value (even when `active == false` in validation mode, or
    // when active during emission).
    if opt_type_lc == "stringlist" {
        let items = resolve_string_list_value(opt_name, dict, rules, ctx)?;
        let joined = items.join(" ");
        check_additional_linker_args(&opt_type_lc, dict, &joined, Some(&items), rules, ctx)?;
        if !active {
            return Ok(EvaluatedOption {
                effective_value: joined,
                args: Vec::new(),
            });
        }
        let args = emit_string_list_args(dict, &items, rules, ctx)?;
        return Ok(EvaluatedOption {
            effective_value: joined,
            args,
        });
    }

    let raw_value = resolve_scalar_value(opt_name, &opt_type_lc, dict, rules, ctx)?;
    let effective_value = normalize_and_validate_scalar(&opt_type_lc, dict, &raw_value)?;

    // Refined `AdditionalLinkerArgs` admission rule: allow iff the selected effective value's
    // linker args evaluate to empty.
    check_additional_linker_args(&opt_type_lc, dict, &effective_value, None, rules, ctx)?;

    if !active {
        return Ok(EvaluatedOption {
            effective_value,
            args: Vec::new(),
        });
    }

    let args = emit_scalar_args(&opt_type_lc, dict, &effective_value, rules, ctx)?;
    Ok(EvaluatedOption {
        effective_value,
        args,
    })
}

fn select_single_def<'a>(
    defs: &'a [StoredOptionDef],
    tool: &str,
) -> Result<&'a StoredOptionDef, LayerAReject> {
    let matching: Vec<&StoredOptionDef> = defs.iter().filter(|d| d.source == tool).collect();
    match matching.as_slice() {
        [only] => Ok(only),
        _ => Err(LayerAReject::ConflictingDefinitions),
    }
}

fn eval_rule_condition(cond: &str, rules: &CertifiedRuleSet, ctx: &EvalContext<'_>) -> TriBool {
    evaluate_condition(cond, &|var| {
        let mut visiting = BTreeSet::new();
        match resolve_var_value(var, rules, ctx, 0, &mut visiting) {
            Ok(Some(v)) => Some(v),
            Ok(None) | Err(_) => None,
        }
    })
}

fn expand_default_value(
    opt_name: &str,
    dict: &BTreeMap<String, SpecValue>,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<String, LayerAReject> {
    let Some(default_val) = dict.get("DefaultValue") else {
        return Ok(String::new());
    };
    let raw_default = flatten_spec_value(default_val);
    if raw_default.trim().is_empty() {
        return Ok(String::new());
    }
    let mut visiting = BTreeSet::new();
    visiting.insert(opt_name.to_string());
    expand_macro_string(&raw_default, None, rules, ctx, 0, &mut visiting)
}

fn resolve_scalar_value(
    opt_name: &str,
    opt_type_lc: &str,
    dict: &BTreeMap<String, SpecValue>,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<String, LayerAReject> {
    if let Some((_, val)) = ctx.extra_bindings.iter().find(|(k, _)| *k == opt_name) {
        return expand_macro_string(val, None, rules, ctx, 0, &mut BTreeSet::new());
    }
    if let Some(explicit) = setting_values::scalar_or_explicit_empty(ctx.settings, opt_name) {
        if explicit.is_empty() {
            // `target.build_settings` stores already-evaluated values where `$(inherited)` with
            // nothing below it collapses to `""`, which is indistinguishable from an explicit
            // `KEY = ""` (which Xcode evaluates as false/`NO` for booleans and `""` for other
            // scalars). Admit when empty behavior agrees with `DefaultValue` (e.g. default-`NO`
            // booleans) and fail closed when they disagree (e.g. `GCC_STRICT_ALIASING = ""` where
            // default is `YES`, or non-empty enum defaults).
            let default_raw = expand_default_value(opt_name, dict, rules, ctx)?;
            let default_eff = normalize_and_validate_scalar(opt_type_lc, dict, &default_raw)?;
            let empty_norm = match opt_type_lc {
                "boolean" | "bool" => "NO",
                _ => "",
            };
            if empty_norm == default_eff {
                return Ok(default_eff);
            }
            return Err(LayerAReject::InvalidValue(format!(
                "<empty or inherited; default is {default_eff}>"
            )));
        }
        if setting_values::has_unresolved(&explicit) {
            return Err(LayerAReject::UnresolvedMacro(explicit));
        }
        return Ok(explicit);
    }
    expand_default_value(opt_name, dict, rules, ctx)
}

fn resolve_string_list_value(
    opt_name: &str,
    dict: &BTreeMap<String, SpecValue>,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<Vec<String>, LayerAReject> {
    if ctx.settings.contains_key(opt_name) {
        let items = setting_values::list(ctx.settings, opt_name);
        for item in &items {
            if setting_values::has_unresolved(item) {
                return Err(LayerAReject::UnresolvedMacro(item.clone()));
            }
        }
        return Ok(items);
    }
    let Some(default_val) = dict.get("DefaultValue") else {
        return Ok(Vec::new());
    };
    let raw_default = flatten_spec_value(default_val);
    if raw_default.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut visiting = BTreeSet::new();
    visiting.insert(opt_name.to_string());
    let expanded = expand_macro_string(&raw_default, None, rules, ctx, 0, &mut visiting)?;
    let items = crate::pbxproj_build::split_shell_words(&expanded)
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !setting_values::is_inherited(s))
        .collect::<Vec<_>>();
    for item in &items {
        if setting_values::has_unresolved(item) {
            return Err(LayerAReject::UnresolvedMacro(item.clone()));
        }
    }
    Ok(items)
}

/// Resolve a macro variable reference:
/// - `Ok(Some(v))` -> defined value (may be empty `""`, which triggers `:default=...` in Xcode).
/// - `Ok(None)` -> undefined variable (eligible for `:default=...`, else fails as unresolved).
/// - `Err(e)` -> hard error (explicit unresolved macro in settings, recursion cycle, depth limit,
///   or unsupported modifier) that MUST propagate and never be swallowed by `:default=...`.
fn resolve_var_value(
    var: &str,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> Result<Option<String>, LayerAReject> {
    if depth >= MAX_MACRO_DEPTH || !visiting.insert(var.to_string()) {
        return Err(LayerAReject::UnresolvedMacro(format!("$({var})")));
    }
    let res = (|| {
        if let Some((_, v)) = ctx.extra_bindings.iter().find(|(k, _)| *k == var) {
            return Ok(Some((*v).to_string()));
        }
        if let Some(explicit) = setting_values::scalar_or_explicit_empty(ctx.settings, var) {
            if setting_values::has_unresolved(&explicit) {
                return Err(LayerAReject::UnresolvedMacro(explicit));
            }
            // Xcode macro expansion substitutes raw setting strings verbatim without coercing
            // lowercase/numeric booleans (`yes`/`true`/`1`/`0`/`no`) or `""` to `YES`/`NO`.
            // Preserving the exact string ensures macro-name-interpolated tables (such as
            // `__ENHANCED_SECURITY_OR_BOUNDS_SAFE_BUFFERS_$(ENABLE_ENHANCED_SECURITY)_...` and
            // `_CLANG_TRIVIAL_AUTO_VAR_INIT_DEFAULT_ENABLE_ZERO_INIT_$(CLANG_ENABLE_STACK_ZERO_INIT)`)
            // fail closed instead of silently diverging from Xcode.
            return Ok(Some(explicit));
        }
        // Look up in certified helper closure, then external defaults closure, then certified
        // options.
        if let Some(defs) = rules.helpers.get(var)
            && let Some(val) = single_default_from_defs(defs)
        {
            return expand_macro_string(&val, None, rules, ctx, depth + 1, visiting).map(Some);
        }
        if let Some(defs) = rules.externals.get(var)
            && let Some(val) = single_default_from_defs(defs)
        {
            return expand_macro_string(&val, None, rules, ctx, depth + 1, visiting).map(Some);
        }
        if let Some(entry) = rules.options.get(var)
            && let Some(val) = single_default_from_defs(&entry.defs)
        {
            return expand_macro_string(&val, None, rules, ctx, depth + 1, visiting).map(Some);
        }
        if is_sparse_empty_xcspec_helper(var, rules) {
            return Ok(Some(String::new()));
        }
        Ok(None)
    })();
    visiting.remove(var);
    res
}

/// Intentional sparse empty entries in `Clang.xcspec`'s library-hardening lookup table:
/// Xcode defines `__LIBRARY_HARDENING_DEFAULT_VALUE_OPT_LEVEL_<opt>_ENHANCED_SECURITY_OR_BOUNDS_SAFE_BUFFERS_YES`
/// for `0, 1, 2, 3, s, fast, z`, plus `0` + `NO`, and omits `1, 2, 3, s, fast, z` + `NO` so
/// Xcode's macro evaluator yields `""` (mapped to `()` by `CommandLineArgs[""]`). Restricting this
/// to declared non-zero `GCC_OPTIMIZATION_LEVEL` values keeps malformed optimization levels
/// failing closed as `UnresolvedMacro`.
fn is_sparse_empty_xcspec_helper(var: &str, rules: &CertifiedRuleSet) -> bool {
    let Some(rest) = var.strip_prefix("__LIBRARY_HARDENING_DEFAULT_VALUE_OPT_LEVEL_") else {
        return false;
    };
    let Some(opt) = rest.strip_suffix("_ENHANCED_SECURITY_OR_BOUNDS_SAFE_BUFFERS_NO") else {
        return false;
    };
    matches!(opt, "1" | "2" | "3" | "s" | "fast" | "z")
        && rules.helpers.contains_key(
            "__LIBRARY_HARDENING_DEFAULT_VALUE_OPT_LEVEL_0_ENHANCED_SECURITY_OR_BOUNDS_SAFE_BUFFERS_NO",
        )
}

fn single_default_from_defs(defs: &[StoredOptionDef]) -> Option<String> {
    let first = defs.first()?;
    let val = first.dict.get("DefaultValue")?;
    let flat = flatten_spec_value(val);
    if defs.iter().skip(1).all(|d| {
        d.dict
            .get("DefaultValue")
            .map(flatten_spec_value)
            .unwrap_or_default()
            == flat
    }) {
        Some(flat)
    } else {
        None
    }
}

/// Expand Xcode `$(...)` / `${...}` macro expressions (including nested `$(A_$(B))` and
/// `:default=FALLBACK` modifiers) against `value_binding`, `ctx`, and `rules`.
fn expand_macro_string(
    input: &str,
    value_binding: Option<&str>,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> Result<String, LayerAReject> {
    if depth >= MAX_MACRO_DEPTH {
        return Err(LayerAReject::UnresolvedMacro(input.to_string()));
    }
    let mut current = input.to_string();
    for _ in 0..MAX_MACRO_EXPANSIONS {
        let Some((open_idx, close_idx)) = find_innermost_macro(&current)? else {
            break;
        };
        let inner = &current[open_idx + 2..close_idx];
        let (var_name, default_fallback) = match inner.split_once(':') {
            None => (inner, None),
            Some((v, modifier)) => {
                if let Some(def) = modifier.strip_prefix("default=") {
                    (v, Some(def))
                } else {
                    // Unsupported Xcode macro modifier (`:lower`, `:base`, etc.): fail closed.
                    return Err(LayerAReject::UnresolvedMacro(current));
                }
            }
        };
        if var_name.is_empty()
            || !var_name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(LayerAReject::UnresolvedMacro(current));
        }
        let replacement = if var_name == "value" {
            match value_binding {
                Some(v) => v.to_string(),
                None => return Err(LayerAReject::UnresolvedMacro(current)),
            }
        } else {
            match resolve_var_value(var_name, rules, ctx, depth + 1, visiting)? {
                Some(v) if !v.is_empty() => v,
                Some(empty) => match default_fallback {
                    Some(def) => def.to_string(),
                    None => empty,
                },
                None => match default_fallback {
                    Some(def) => def.to_string(),
                    None => return Err(LayerAReject::UnresolvedMacro(format!("$({var_name})"))),
                },
            }
        };
        let mut next = String::with_capacity(current.len() + replacement.len());
        next.push_str(&current[..open_idx]);
        next.push_str(&replacement);
        next.push_str(&current[close_idx + 1..]);
        current = next;
    }
    if current.contains("$(") || current.contains("${") {
        return Err(LayerAReject::UnresolvedMacro(current));
    }
    Ok(current)
}

/// Locate the innermost balanced `$(...)` or `${...}` macro in `s`, failing closed if nesting
/// exceeds [`MAX_MACRO_DEPTH`].
fn find_innermost_macro(s: &str) -> Result<Option<(usize, usize)>, LayerAReject> {
    let b = s.as_bytes();
    let mut stack: Vec<(usize, u8)> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'$' && (b[i + 1] == b'(' || b[i + 1] == b'{') {
            let close = if b[i + 1] == b'(' { b')' } else { b'}' };
            stack.push((i, close));
            if stack.len() > MAX_MACRO_DEPTH {
                return Err(LayerAReject::UnresolvedMacro(s.to_string()));
            }
            i += 2;
            continue;
        }
        if let Some(&(open, close)) = stack.last()
            && b[i] == close
        {
            return Ok(Some((open, i)));
        }
        i += 1;
    }
    Ok(None)
}

fn parse_bool_token(s: &str) -> Option<bool> {
    let t = s.trim();
    if t.eq_ignore_ascii_case("YES") || t.eq_ignore_ascii_case("true") || t == "1" {
        Some(true)
    } else if t.eq_ignore_ascii_case("NO") || t.eq_ignore_ascii_case("false") || t == "0" {
        Some(false)
    } else {
        None
    }
}

fn normalize_and_validate_scalar(
    opt_type_lc: &str,
    dict: &BTreeMap<String, SpecValue>,
    raw: &str,
) -> Result<String, LayerAReject> {
    let trimmed = raw.trim();
    match opt_type_lc {
        "boolean" | "bool" => {
            if trimmed.is_empty() {
                return Ok("NO".to_string());
            }
            match parse_bool_token(trimmed) {
                Some(true) => Ok("YES".to_string()),
                Some(false) => Ok("NO".to_string()),
                None => Err(LayerAReject::InvalidValue(raw.to_string())),
            }
        }
        "enumeration" => {
            if trimmed.is_empty()
                && dict
                    .get("CommandLineArgs")
                    .and_then(SpecValue::as_dict)
                    .is_some_and(|m| m.contains_key(""))
            {
                return Ok(String::new());
            }
            let allowed = declared_enum_values(dict);
            if !allowed.is_empty() {
                if allowed.iter().any(|v| v == trimmed) {
                    return Ok(trimmed.to_string());
                }
                // Xcode `Type = Enumeration` looks up `CommandLineArgs` by exact case-sensitive
                // key (verified on Xcode 27.2: `CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT=yes` and
                // `CLANG_OMIT_FRAME_POINTERS=yes` emit NO flags, unlike `YES`). Fail closed on
                // non-exact tokens instead of coercing them via `parse_bool_token`.
                return Err(LayerAReject::InvalidValue(raw.to_string()));
            }
            Ok(trimmed.to_string())
        }
        _ => Ok(trimmed.to_string()),
    }
}

fn declared_enum_values(dict: &BTreeMap<String, SpecValue>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(vals) = dict.get("Values").and_then(SpecValue::as_array) {
        for v in vals {
            match v {
                SpecValue::String(s) => out.push(s.clone()),
                SpecValue::Dict(d) => {
                    if let Some(s) = d.get("Value").and_then(SpecValue::as_str) {
                        out.push(s.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if out.is_empty()
        && let Some(map) = dict.get("CommandLineArgs").and_then(SpecValue::as_dict)
    {
        for k in map.keys() {
            if k != "<<otherwise>>" {
                out.push(k.clone());
            }
        }
    }
    out
}

fn find_value_entry_dict<'a>(
    dict: &'a BTreeMap<String, SpecValue>,
    effective_value: &str,
) -> Option<&'a BTreeMap<String, SpecValue>> {
    dict.get("Values")
        .and_then(SpecValue::as_array)?
        .iter()
        .filter_map(SpecValue::as_dict)
        .find(|vd| vd.get("Value").and_then(SpecValue::as_str) == Some(effective_value))
}

fn check_additional_linker_args(
    opt_type_lc: &str,
    dict: &BTreeMap<String, SpecValue>,
    effective_value: &str,
    list_items: Option<&[String]>,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<(), LayerAReject> {
    let mut linker_specs: Vec<&SpecValue> = Vec::new();
    if let Some(vd) = find_value_entry_dict(dict, effective_value)
        && let Some(ala) = vd.get("AdditionalLinkerArgs")
    {
        linker_specs.push(ala);
    }
    if let Some(ala) = dict.get("AdditionalLinkerArgs") {
        linker_specs.push(ala);
    }
    for spec in linker_specs {
        if list_items.is_none() && matches!(spec, SpecValue::Array(_) | SpecValue::String(_)) {
            let should_emit = match opt_type_lc {
                "boolean" | "bool" => effective_value == "YES",
                _ => !effective_value.is_empty(),
            };
            if !should_emit {
                continue;
            }
        }
        let resolved = resolve_arg_spec(spec, effective_value, list_items, rules, ctx)?;
        if !resolved.is_empty() {
            return Err(LayerAReject::NonEmptyAdditionalLinkerArgs {
                value: effective_value.to_string(),
                args: resolved,
            });
        }
    }
    Ok(())
}

fn resolve_arg_spec(
    spec: &SpecValue,
    effective_value: &str,
    list_items: Option<&[String]>,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<Vec<String>, LayerAReject> {
    match spec {
        SpecValue::Dict(map) => {
            let entry = map
                .get(effective_value)
                .or_else(|| map.get("<<otherwise>>"))
                .ok_or_else(|| LayerAReject::InvalidValue(effective_value.to_string()))?;
            expand_arg_list(entry, effective_value, rules, ctx)
        }
        SpecValue::Array(_) | SpecValue::String(_) => {
            if let Some(items) = list_items {
                let mut out = Vec::new();
                for item in items {
                    out.extend(expand_arg_list(spec, item, rules, ctx)?);
                }
                Ok(out)
            } else {
                expand_arg_list(spec, effective_value, rules, ctx)
            }
        }
        SpecValue::Data(_) => Err(LayerAReject::UnsupportedFlagTemplate("binary data".into())),
    }
}

fn expand_arg_list(
    val: &SpecValue,
    value_binding: &str,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<Vec<String>, LayerAReject> {
    match val {
        SpecValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| LayerAReject::UnsupportedFlagTemplate(format!("{item:?}")))?;
                let expanded = expand_macro_string(
                    s,
                    Some(value_binding),
                    rules,
                    ctx,
                    0,
                    &mut BTreeSet::new(),
                )?;
                out.push(expanded);
            }
            Ok(out)
        }
        SpecValue::String(s) => {
            if s.is_empty() {
                return Ok(Vec::new());
            }
            let expanded =
                expand_macro_string(s, Some(value_binding), rules, ctx, 0, &mut BTreeSet::new())?;
            Ok(vec![expanded])
        }
        other => Err(LayerAReject::UnsupportedFlagTemplate(format!("{other:?}"))),
    }
}

fn emit_scalar_args(
    opt_type_lc: &str,
    dict: &BTreeMap<String, SpecValue>,
    effective_value: &str,
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<Vec<String>, LayerAReject> {
    if let Some(vd) = find_value_entry_dict(dict, effective_value) {
        if let Some(args_spec) = vd.get("CommandLineArgs") {
            return resolve_arg_spec(args_spec, effective_value, None, rules, ctx);
        }
        if let Some(flag) = vd.get("CommandLineFlag").and_then(SpecValue::as_str) {
            return Ok(if flag.is_empty() {
                Vec::new()
            } else {
                vec![flag.to_string()]
            });
        }
        if let Some(prefix) = vd.get("CommandLinePrefixFlag").and_then(SpecValue::as_str) {
            return Ok(vec![format!("{prefix}{effective_value}")]);
        }
    }

    if let Some(args_spec) = dict.get("CommandLineArgs") {
        if matches!(args_spec, SpecValue::Array(_) | SpecValue::String(_)) {
            let should_emit = match opt_type_lc {
                "boolean" | "bool" => effective_value == "YES",
                _ => !effective_value.is_empty(),
            };
            if !should_emit {
                return Ok(Vec::new());
            }
        }
        return resolve_arg_spec(args_spec, effective_value, None, rules, ctx);
    }

    if let Some(flag) = dict.get("CommandLineFlag").and_then(SpecValue::as_str) {
        return match opt_type_lc {
            "boolean" | "bool" => Ok(if effective_value == "YES" && !flag.is_empty() {
                vec![flag.to_string()]
            } else {
                Vec::new()
            }),
            _ => {
                if effective_value.is_empty() {
                    Ok(Vec::new())
                } else if flag.is_empty() {
                    Ok(vec![effective_value.to_string()])
                } else {
                    Ok(vec![flag.to_string(), effective_value.to_string()])
                }
            }
        };
    }

    if let Some(prefix) = dict
        .get("CommandLinePrefixFlag")
        .and_then(SpecValue::as_str)
    {
        return match opt_type_lc {
            "boolean" | "bool" => Ok(if effective_value == "YES" && !prefix.is_empty() {
                vec![prefix.to_string()]
            } else {
                Vec::new()
            }),
            _ => {
                if effective_value.is_empty() {
                    Ok(Vec::new())
                } else {
                    Ok(vec![format!("{prefix}{effective_value}")])
                }
            }
        };
    }

    Ok(Vec::new())
}

fn emit_string_list_args(
    dict: &BTreeMap<String, SpecValue>,
    items: &[String],
    rules: &CertifiedRuleSet,
    ctx: &EvalContext<'_>,
) -> Result<Vec<String>, LayerAReject> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(args_spec) = dict.get("CommandLineArgs") {
        return resolve_arg_spec(args_spec, &items.join(" "), Some(items), rules, ctx);
    }
    if let Some(flag) = dict.get("CommandLineFlag").and_then(SpecValue::as_str) {
        let mut out = Vec::new();
        for item in items {
            if !flag.is_empty() {
                out.push(flag.to_string());
            }
            out.push(item.clone());
        }
        return Ok(out);
    }
    if let Some(prefix) = dict
        .get("CommandLinePrefixFlag")
        .and_then(SpecValue::as_str)
    {
        return Ok(items.iter().map(|i| format!("{prefix}{i}")).collect());
    }
    Ok(Vec::new())
}

/// Map a Direct Engine [`SourceLanguage`] to its Xcode `.xcspec` `FileTypes` identifier.
pub fn source_language_file_type(language: &SourceLanguage) -> Option<&'static str> {
    match language {
        SourceLanguage::C => Some("sourcecode.c.c"),
        SourceLanguage::Cpp => Some("sourcecode.cpp.cpp"),
        SourceLanguage::ObjC => Some("sourcecode.c.objc"),
        SourceLanguage::ObjCpp => Some("sourcecode.cpp.objcpp"),
        SourceLanguage::Assembly | SourceLanguage::Swift => None,
    }
}

/// Evaluate the admitted Layer A Clang options in certified `Clang.xcspec` + `AppearsAfter`
/// order against hash-certified `.xcspec` rules. Returns empty when no certified rules are
/// available (project-level `xcode-spec-drift` in `eligibility::spec_drift_inputs` and
/// `filter_direct_plan_unsupported_inputs` fails closed before compilation).
pub(crate) fn evaluate_clang_layer_a(
    rules: Option<&CertifiedRuleSet>,
    names: &[&str],
    settings: &BTreeMap<String, String>,
    language: &SourceLanguage,
    opt_flag: &str,
    modules_enabled: bool,
) -> Vec<String> {
    let Some(file_type) = source_language_file_type(language) else {
        return Vec::new();
    };
    let Some(rules) = rules else {
        return Vec::new();
    };
    let extra = [
        (
            "CLANG_ENABLE_MODULES",
            if modules_enabled { "YES" } else { "NO" },
        ),
        (
            "LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS",
            if opt_flag == "-Ofast" { "YES" } else { "NO" },
        ),
    ];
    let ctx = EvalContext {
        tool: "Clang",
        settings,
        file_type: Some(file_type),
        arch: None,
        extra_bindings: &extra,
        validate_all_targets: false,
    };
    let Ok(ordered) = verify_batch_relative_order(rules, names) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in ordered {
        if let Ok(ev) = evaluate_option_rule(rules, name, &ctx) {
            out.extend(ev.args);
        }
    }
    out
}

/// Validate every admitted Layer A Clang option under `settings`, returning `(setting, value)`
/// issues for any invalid value, unresolved macro, uncertified rule, `AppearsAfter` cycle,
/// unknown `Condition` / `CommandLineCondition`, or non-empty `AdditionalLinkerArgs`.
///
/// When `rules` is `None`, returns empty rather than blaming `names[0]` as a per-target
/// `unmodeled-setting`; unavailable certified `.xcspec` rules are gated once at project scope
/// under `xcode-spec-drift` in `eligibility::spec_drift_inputs` /
/// `filter_direct_plan_unsupported_inputs`.
pub(crate) fn clang_layer_a_issues(
    rules: Option<&CertifiedRuleSet>,
    names: &[&str],
    settings: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let Some(rules) = rules else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(2);
    match setting_values::boolean(settings, "CLANG_ENABLE_MODULES") {
        Ok(Some(true)) | Ok(None) => extra.push(("CLANG_ENABLE_MODULES", "YES")),
        Ok(Some(false)) => extra.push(("CLANG_ENABLE_MODULES", "NO")),
        Err(_) => {
            // Invalid/unresolved `CLANG_ENABLE_MODULES` stays unbound so condition checks
            // fail closed as `UnknownCondition` (and `Owner::Engine` reports it too).
        }
    }
    let opt_raw = setting_values::scalar(settings, "GCC_OPTIMIZATION_LEVEL");
    match opt_raw.as_deref() {
        Some(v) if setting_values::has_unresolved(v) => {}
        Some("fast" | "-Ofast") => {
            extra.push(("LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS", "YES"));
        }
        _ => {
            extra.push(("LLVM_IMPLICIT_AGGRESSIVE_OPTIMIZATIONS", "NO"));
        }
    }
    let ctx = EvalContext {
        tool: "Clang",
        settings,
        file_type: None,
        arch: None,
        extra_bindings: &extra,
        validate_all_targets: true,
    };
    let ordered = match verify_batch_relative_order(rules, names) {
        Ok(ordered) => ordered,
        Err(reject) => {
            out.push((
                names.first().copied().unwrap_or("Clang").to_string(),
                reject.issue_value(),
            ));
            names.to_vec()
        }
    };
    for name in ordered {
        if let Err(reject) = evaluate_option_rule(rules, name, &ctx) {
            out.push((name.to_string(), reject.issue_value()));
        }
    }
    out
}

/// `(option_name, emitted_args)` pairs produced by Layer A option batch evaluation.
pub(crate) type LayerAOptionArgs = Vec<(String, Vec<String>)>;

/// `(setting_name, rejected_value)` issues reported by Layer A evaluation.
pub(crate) type LayerAIssues = Vec<(String, String)>;

/// Evaluate admitted Layer A AssetCatalog pure-flag options (`AssetCatalogCompiler.xcspec`)
/// against hash-certified `.xcspec` rules.
///
/// Returns `(evaluated, issues)` without short-circuiting so `actool_settings` can also validate
/// `ASSETCATALOG_OTHER_FLAGS` against its engine-owned flag denylist and report every issue
/// deterministically in one pass. When `rules` is `None`, returns empty tuples rather than
/// blaming `names[0]` as a per-target `unmodeled-setting`; unavailable certified `.xcspec` rules
/// are gated once at project scope under `xcode-spec-drift`.
pub(crate) fn evaluate_actool_layer_a(
    rules: Option<&CertifiedRuleSet>,
    names: &[&str],
    settings: &BTreeMap<String, String>,
    platform: xcloom_core::config::ApplePlatform,
) -> (LayerAOptionArgs, LayerAIssues) {
    let Some(rules) = rules else {
        return (Vec::new(), Vec::new());
    };
    let mut out = Vec::new();
    let mut issues = Vec::new();
    let domains = super::domain_chain(platform);
    // `MacOSX.platform/Info.plist` overrides `CopyPNGFile.xcspec`'s `COMPRESS_PNG_FILES = YES`
    // default to `NO` on macOS. Only bind the platform default when the target leaves
    // `COMPRESS_PNG_FILES` unset so explicit target settings (including invalid/unresolved values)
    // are always evaluated verbatim.
    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(1);
    if platform == xcloom_core::config::ApplePlatform::MacOs
        && setting_values::scalar_or_explicit_empty(settings, "COMPRESS_PNG_FILES").is_none()
    {
        extra.push(("COMPRESS_PNG_FILES", "NO"));
    }
    let ctx = EvalContext {
        tool: "AssetCatalogCompiler",
        settings,
        file_type: None,
        arch: None,
        extra_bindings: &extra,
        validate_all_targets: false,
    };
    let ordered = match verify_batch_relative_order(rules, names) {
        Ok(ordered) => ordered,
        Err(reject) => {
            issues.push((
                names
                    .first()
                    .copied()
                    .unwrap_or("AssetCatalogCompiler")
                    .to_string(),
                reject.issue_value(),
            ));
            names.to_vec()
        }
    };
    for name in ordered {
        if let Some(entry) = rules.get(name)
            && entry.defs.len() == 1
            && entry.defs[0].source == "AssetCatalogCompiler"
            && !entry.defs[0].domain.is_empty()
            && !domains.contains(&entry.defs[0].domain.as_str())
        {
            continue;
        }
        match evaluate_option_rule(rules, name, &ctx) {
            Ok(ev) => out.push((name.to_string(), ev.args)),
            Err(reject) => issues.push((name.to_string(), reject.issue_value())),
        }
    }
    (out, issues)
}

/// Evaluate admitted Layer A `Swift.xcspec` pure-flag options (such as
/// `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING`) in certified relative order against
/// hash-certified `.xcspec` rules. Returns empty when certified rules are unavailable
/// (project-level `xcode-spec-drift` fails closed before compilation).
pub(crate) fn evaluate_swift_layer_a(
    rules: Option<&CertifiedRuleSet>,
    names: &[&str],
    settings: &BTreeMap<String, String>,
) -> Vec<String> {
    let Some(rules) = rules else {
        return Vec::new();
    };
    let ctx = EvalContext {
        tool: "Swift",
        settings,
        file_type: None,
        arch: None,
        extra_bindings: &[],
        validate_all_targets: false,
    };
    let Ok(ordered) = verify_batch_relative_order(rules, names) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in ordered {
        if let Ok(ev) = evaluate_option_rule(rules, name, &ctx) {
            out.extend(ev.args);
        }
    }
    out
}

/// Validate admitted Layer A `Swift.xcspec` pure-flag options under `settings`, reporting any
/// invalid value, unresolved macro, uncertified rule, or relative-order drift.
///
/// When `rules` is `None`, returns empty rather than blaming `names[0]` as a per-target
/// `unmodeled-setting`; unavailable certified `.xcspec` rules are gated once at project scope
/// under `xcode-spec-drift`.
pub(crate) fn swift_layer_a_issues(
    rules: Option<&CertifiedRuleSet>,
    names: &[&str],
    settings: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let Some(rules) = rules else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let ctx = EvalContext {
        tool: "Swift",
        settings,
        file_type: None,
        arch: None,
        extra_bindings: &[],
        validate_all_targets: true,
    };
    let ordered = match verify_batch_relative_order(rules, names) {
        Ok(ordered) => ordered,
        Err(reject) => {
            out.push((
                names.first().copied().unwrap_or("Swift").to_string(),
                reject.issue_value(),
            ));
            names.to_vec()
        }
    };
    for name in ordered {
        if let Err(reject) = evaluate_option_rule(rules, name, &ctx) {
            out.push((name.to_string(), reject.issue_value()));
        }
    }
    out
}

/// Oracle-only wrapper exposing the active Xcode's Layer A `Swift.xcspec` evaluation to
/// integration tests without widening the public library surface.
#[cfg(feature = "oracle-tests")]
pub fn oracle_evaluate_swift_layer_a_active(settings: &BTreeMap<String, String>) -> Vec<String> {
    let rules = crate::product_spec::live::certified_rules_for_developer_dir(None)
        .expect("active Xcode certified Layer A rules unavailable");
    evaluate_swift_layer_a(
        Some(rules.as_ref()),
        SWIFT_LAYER_A_CANONICAL_ORDER,
        settings,
    )
}

#[cfg(test)]
#[path = "rule_eval_tests.rs"]
mod tests;
