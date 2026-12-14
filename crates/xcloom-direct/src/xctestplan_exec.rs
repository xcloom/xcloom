//! Macro expansion, selection-ID partitioning, binary `.xctestconfiguration` archive emission,
//! and hosted iOS Simulator test outcome classification for `.xctestplan` and `.xcscheme` runs.

use super::{resolve_scheme_test_config_for_file, ResolvedSchemeTestConfig, TargetTestSelection};
use crate::pbxproj_build::PbxProject;
use crate::unsupported::UnsupportedInput;
use anyhow::{Context, Result};
use plist::{Dictionary as PlistDict, Uid as PlistUid, Value as PlistValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use xcloom_core::fs_safe::read_bounded_regular_bytes;

fn contains_macro_ref(s: &str) -> bool {
    s.contains("$(") || s.contains("${")
}

/// Expand `$(VAR)` / `${VAR}` references in `raw` using ONLY `vars` (never reading ambient host
/// process env). Returns `(expanded, unresolved_macro_names)`.
pub fn expand_safe_build_macros(
    raw: &str,
    vars: &BTreeMap<String, String>,
) -> (String, Vec<String>) {
    let mut current = raw.to_string();
    let mut unresolved = Vec::new();
    for _pass in 0..8 {
        if !contains_macro_ref(&current) {
            break;
        }
        let bytes = current.as_bytes();
        let mut out = String::with_capacity(current.len());
        let mut i = 0usize;
        let mut made_progress = false;
        while i < bytes.len() {
            if bytes[i] == b'$'
                && i + 1 < bytes.len()
                && (bytes[i + 1] == b'(' || bytes[i + 1] == b'{')
            {
                let close = if bytes[i + 1] == b'(' { b')' } else { b'}' };
                if let Some(rel_end) = current[i + 2..].find(close as char) {
                    let var_expr = current[i + 2..i + 2 + rel_end].trim();
                    if let Some(val) = vars.get(var_expr) {
                        out.push_str(val);
                        made_progress = true;
                        i += 2 + rel_end + 1;
                        continue;
                    }
                    if !var_expr.is_empty() && !unresolved.iter().any(|u| u == var_expr) {
                        unresolved.push(var_expr.to_string());
                    }
                    out.push_str(&current[i..i + 2 + rel_end + 1]);
                    i += 2 + rel_end + 1;
                    continue;
                }
            }
            let ch = current[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        current = out;
        if !made_progress {
            break;
        }
    }
    (current, unresolved)
}

/// Expand safe target build variables for resolved scheme/test-plan environment variables and
/// command-line arguments. NEVER consults ambient host process environment variables; any
/// unresolved `$(VAR)` / `${VAR}` macro, NUL byte, or unclosed quote fails closed via an explicit
/// `UnsupportedInput`.
pub fn expand_scheme_test_args_env(
    config: &ResolvedSchemeTestConfig,
    proj: &PbxProject,
    configuration: &str,
    products_dir: Option<&Path>,
    scheme_label: &str,
) -> (BTreeMap<String, String>, Vec<String>, Vec<UnsupportedInput>) {
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    // Xcode only performs build-setting macro expansion when an expansion target is configured
    // (`targetForVariableExpansion` in `.xctestplan`, or `<MacroExpansion>` /
    // `<BuildableProductRunnable>` in `.xcscheme`). When none is configured, keep `vars` empty so
    // any `$(...)` / `${...}` reference fails closed rather than diverging from Xcode.
    let expansion_target = config
        .variable_expansion_target
        .as_deref()
        .and_then(|name| {
            proj.targets
                .iter()
                .find(|t| t.name == name || t.product_name == name || t.id == name)
        });
    if let Some(target) = expansion_target {
        let src_root = proj.source_root.display().to_string();
        vars.insert("SOURCE_ROOT".to_string(), src_root.clone());
        vars.insert("SRCROOT".to_string(), src_root.clone());
        vars.insert("PROJECT_DIR".to_string(), src_root);
        if let Some(proj_name) = proj
            .pbxproj_path
            .parent()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
        {
            vars.insert("PROJECT_NAME".to_string(), proj_name.to_string());
        }
        if !configuration.trim().is_empty() {
            vars.insert(
                "CONFIGURATION".to_string(),
                configuration.trim().to_string(),
            );
        }
        let prod_dir_val = products_dir
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<BUILT_PRODUCTS_DIR>".to_string());
        vars.insert("BUILT_PRODUCTS_DIR".to_string(), prod_dir_val.clone());
        vars.insert("TARGET_BUILD_DIR".to_string(), prod_dir_val.clone());
        vars.insert("CONFIGURATION_BUILD_DIR".to_string(), prod_dir_val);
        for (k, v) in &target.build_settings {
            if !contains_macro_ref(v) {
                vars.insert(k.clone(), v.clone());
            }
        }
        vars.insert("TARGET_NAME".to_string(), target.name.clone());
        vars.insert("PRODUCT_NAME".to_string(), target.product_name.clone());
        vars.insert(
            "PRODUCT_MODULE_NAME".to_string(),
            target.module_name.clone(),
        );
        vars.insert(
            "PRODUCT_BUNDLE_IDENTIFIER".to_string(),
            target.bundle_id.clone(),
        );
    }

    let mut env_out: BTreeMap<String, String> = BTreeMap::new();
    let mut args_out: Vec<String> = Vec::new();
    let mut issues: Vec<UnsupportedInput> = Vec::new();
    let mut seen_unresolved: BTreeSet<String> = BTreeSet::new();

    for (k, raw_v) in &config.raw_environment {
        let (expanded, unresolved) = expand_safe_build_macros(raw_v, &vars);
        for u in unresolved {
            if seen_unresolved.insert(u.clone()) {
                issues.push(UnsupportedInput::new(
                    "test-environment",
                    None,
                    format!(
                        "scheme '{scheme_label}' test environment variable '{k}' references unresolved macro '{u}'"
                    ),
                ));
            }
        }
        if expanded.contains('\0') {
            issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!(
                    "scheme '{scheme_label}' test environment variable '{k}' contains a NUL byte"
                ),
            ));
            continue;
        }
        env_out.insert(k.clone(), expanded);
    }
    for raw_arg in &config.raw_arguments {
        let (expanded, unresolved) = expand_safe_build_macros(raw_arg, &vars);
        for u in unresolved {
            if seen_unresolved.insert(u.clone()) {
                issues.push(UnsupportedInput::new(
                    "test-environment",
                    None,
                    format!(
                        "scheme '{scheme_label}' test launch argument references unresolved macro '{u}'"
                    ),
                ));
            }
        }
        if expanded.contains('\0') {
            issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!("scheme '{scheme_label}' test launch argument contains a NUL byte"),
            ));
            continue;
        }
        match shlex::split(&expanded) {
            Some(words) => args_out.extend(words),
            None => issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!(
                    "scheme '{scheme_label}' test launch argument has unbalanced shell quoting"
                ),
            )),
        }
    }

    (env_out, args_out, issues)
}

/// A shared scheme can deliberately enable no tests. Only an implicit scheme
/// may infer test bundles from the project when there are no named testables.
pub fn validate_testplan_targets_against_project(
    config: &ResolvedSchemeTestConfig,
    proj: &PbxProject,
    scheme_label: &str,
) -> Vec<UnsupportedInput> {
    if !config.uses_test_plan && config.testable_names.is_empty() {
        return vec![UnsupportedInput::new(
            "test-selection",
            None,
            format!("scheme '{scheme_label}' has no enabled test targets"),
        )];
    }
    let mut issues = Vec::new();
    for name in &config.testable_names {
        if !proj.has_test_target(name) {
            issues.push(UnsupportedInput::new(
                if config.uses_test_plan {
                    "test-plan"
                } else {
                    "test-selection"
                },
                Some(name),
                format!(
                    "scheme '{scheme_label}' cannot resolve test target '{name}' by target name"
                ),
            ));
        }
    }
    issues
}

/// Fully resolved & macro-expanded test execution metadata for a loaded `PbxProject`, shared
/// identically between `preflight.rs` and `tests_build.rs` so preflight and build never drift.
#[derive(Debug, Clone, Default)]
pub struct ResolvedProjectTestExecution {
    pub test_env: BTreeMap<String, String>,
    pub test_args: Vec<String>,
    pub per_target_selection: BTreeMap<String, TargetTestSelection>,
    pub unsupported_issues: Vec<UnsupportedInput>,
}

/// Resolve `.xcscheme` / `.xctestplan` per-target test selection, safe target build-variable
/// macro expansion, and enabled-target validation against `proj`.
pub fn resolve_scheme_test_execution_for_project(
    scheme_file: Option<&Path>,
    confine_root: Option<&Path>,
    proj: &PbxProject,
    configuration: &str,
    products_dir: Option<&Path>,
) -> ResolvedProjectTestExecution {
    let Some(file) = scheme_file else {
        return ResolvedProjectTestExecution::default();
    };
    let scheme_label = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("scheme");
    let Ok(raw) = crate::xcscheme::read_scheme_file(file, confine_root) else {
        return ResolvedProjectTestExecution::default();
    };
    let parsed = crate::xcscheme::parse_xcscheme_xml(&raw);
    if parsed.parse_error.is_some() {
        return ResolvedProjectTestExecution::default();
    }
    let owner_container = file
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap_or(file);
    let effective_root = confine_root.or_else(|| owner_container.parent());
    let cfg = resolve_scheme_test_config_for_file(file, &parsed, effective_root, None);
    let eff_config = if !configuration.trim().is_empty() {
        configuration.trim()
    } else {
        parsed.test_configuration.as_deref().unwrap_or("Debug")
    };
    let (test_env, test_args, macro_issues) =
        expand_scheme_test_args_env(&cfg, proj, eff_config, products_dir, scheme_label);
    let plan_target_issues = validate_testplan_targets_against_project(&cfg, proj, scheme_label);
    let mut unsupported_issues = cfg.unsupported_issues;
    unsupported_issues.extend(macro_issues);
    unsupported_issues.extend(plan_target_issues);
    ResolvedProjectTestExecution {
        test_env,
        test_args,
        per_target_selection: cfg.per_target_selection,
        unsupported_issues,
    }
}

/// Normalize a raw `<SkippedTests>` / `<SelectedTests>` / `.xctestplan` / `--filter` test
/// identifier to a target-relative form (`ClassName`, `ClassName/testMethod`, `Suite/func()`, etc.).
///
/// Strips a leading `<Target>/` segment when segment 0 matches one of the bundle's
/// `(stem, target_name, module_name)` aliases AND either:
/// - there are 3 or more segments (`Target/Class/method`), OR
/// - there are 2 segments (`Target/Class`) and segment 1 is not a method (`!starts_with("test")`
///   and does not contain `'('`), matching `direct_filters.rs`.
pub fn normalize_target_relative_test_id(raw: &str, aliases: (&str, &str, &str)) -> String {
    let trimmed = raw.trim().trim_start_matches('/');
    let segs: Vec<&str> = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() >= 2 {
        let first = segs[0];
        let matches_target = (!aliases.0.is_empty() && first == aliases.0)
            || (!aliases.1.is_empty() && first == aliases.1)
            || (!aliases.2.is_empty() && first == aliases.2);
        let strip_prefix = matches_target
            && (segs.len() >= 3 || (!segs[1].starts_with("test") && !segs[1].contains('(')));
        if strip_prefix {
            return segs[1..].join("/");
        }
    }
    segs.join("/")
}

/// Whether `rel_id` is syntactically an XCTest class or method identifier (including Xcode's
/// `.xctestplan` spelling `ClassName/testMethod()` with trailing empty parens).
pub fn looks_like_xctest_relative_id(rel_id: &str) -> bool {
    let trimmed = rel_id.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.contains('"') {
        return false;
    }
    let segs: Vec<&str> = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    match segs.as_slice() {
        [cls] => !cls.contains('(') && !cls.contains(')') && !cls.contains('.'),
        [cls, meth] => {
            if cls.contains('(') || cls.contains(')') || cls.contains('.') {
                return false;
            }
            let bare = meth.strip_suffix("()").unwrap_or(meth);
            !bare.contains('(')
                && !bare.contains(')')
                && !bare.contains(':')
                && bare.starts_with("test")
        }
        _ => false,
    }
}

pub(crate) fn escape_swift_testing_regex_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len() + 8);
    for ch in seg.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Format a target-relative `.xctestplan` / `<SkippedTests>` / `<SelectedTests>` identifier as an
/// anchored Swift Testing regex so prefix-sharing tests and suites never collide:
/// - Function IDs ending in `)` (e.g. `AuthTests/login()` or `MathSuite/adds(a:b:)`) keep their
///   escaped parentheses and anchor both boundaries: `(?:^|[./])AuthTests[./]login\(\)(?:/|$)`.
///   Trailing `(?:/|$)` is required because Xcode's Swift Testing `Test.ID` appends
///   `/<File.swift>:<line>:<col>` after `()` when matching `--filter`/`--skip` regexes, while still
///   preventing `login()` from matching `loginWithSSO()`.
/// - Suite-only IDs (e.g. `ColorTests` or `Outer/Inner`) anchor segment boundaries on both sides:
///   `(?:^|[./])ColorTests(?:[./]|$)`.
pub fn format_swift_testing_exact_selection_regex(rel_id: &str) -> String {
    let trimmed = rel_id.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let segs: Vec<&str> = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return String::new();
    }
    let mut escaped_parts = Vec::with_capacity(segs.len());
    for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        if !is_last && !seg.contains('(') && seg.contains('.') {
            let sub: Vec<String> = seg
                .split('.')
                .filter(|s| !s.is_empty())
                .map(escape_swift_testing_regex_segment)
                .collect();
            escaped_parts.push(sub.join("[./]"));
        } else {
            escaped_parts.push(escape_swift_testing_regex_segment(seg));
        }
    }
    let body = escaped_parts.join("[./]");
    if segs.last().is_some_and(|last| last.ends_with(')')) {
        format!("(?:^|[./]){body}(?:/|$)")
    } else {
        format!("(?:^|[./]){body}(?:[./]|$)")
    }
}

/// Partition target-relative test selection identifiers into `(xctest_ids, swift_testing_regexes)`
/// according to which frameworks the bundle actually uses.
///
/// Xcode `.xctestplan` writes XCTest methods as `ClassName/testFoo()` (with trailing `()`), so
/// `ClassName/testFoo()` maps to XCTest (`ClassName/testFoo`) whenever the bundle uses XCTest,
/// and also to Swift Testing when the bundle uses Swift Testing.
pub fn partition_selection_ids_for_bundle(
    ids: &[String],
    aliases: (&str, &str, &str),
    uses_xctest: bool,
    uses_swift_testing: bool,
) -> (Vec<String>, Vec<String>) {
    let mut xctest_ids = Vec::new();
    let mut st_regexes = Vec::new();
    for raw in ids {
        let rel = normalize_target_relative_test_id(raw, aliases);
        if rel.is_empty() {
            continue;
        }
        let is_xct_shape = looks_like_xctest_relative_id(&rel);
        if uses_xctest && is_xct_shape {
            let xct_norm = rel.trim_end_matches("()").to_string();
            if !xctest_ids.contains(&xct_norm) {
                xctest_ids.push(xct_norm);
            }
        }
        if uses_swift_testing {
            let include_st =
                !uses_xctest || !is_xct_shape || !rel.contains('/') || rel.ends_with("()");
            if include_st {
                let rx = format_swift_testing_exact_selection_regex(&rel);
                if !rx.is_empty() && !st_regexes.contains(&rx) {
                    st_regexes.push(rx);
                }
            }
        }
    }
    (xctest_ids, st_regexes)
}

fn percent_encode_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity("file://".len() + raw.len() + 16);
    out.push_str("file://");
    for b in raw.as_bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(*b, b'/' | b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Write a pure-Rust `NSKeyedArchiver` `formatVersion = 2` `.xctestconfiguration` binary plist
/// understood directly by Xcode's `xctest` agent and `XCTestConfigurationLoader` (both macOS and
/// iOS Simulator). Supports simultaneous `tests_to_run` allowlists and `tests_to_skip` skiplists
/// for both Swift and Objective-C `XCTestCase` classes and methods.
pub fn write_xctest_configuration_file(
    out_path: &Path,
    test_bundle_path: &Path,
    tests_to_run: Option<&[String]>,
    tests_to_skip: Option<&[String]>,
) -> Result<()> {
    let abs_bundle_path = if test_bundle_path.is_absolute() {
        test_bundle_path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolving current working directory for .xctestconfiguration URL")?
            .join(test_bundle_path)
    };

    let mut objects: Vec<PlistValue> = vec![PlistValue::String("$null".to_string())];
    let add = |objects: &mut Vec<PlistValue>, val: PlistValue| -> PlistUid {
        let idx = objects.len() as u64;
        objects.push(val);
        PlistUid::new(idx)
    };
    let make_class = |classname: &str, classes: &[&str]| -> PlistValue {
        let mut d = PlistDict::new();
        d.insert(
            "$classname".to_string(),
            PlistValue::String(classname.to_string()),
        );
        d.insert(
            "$classes".to_string(),
            PlistValue::Array(
                classes
                    .iter()
                    .map(|c| PlistValue::String((*c).to_string()))
                    .collect(),
            ),
        );
        PlistValue::Dictionary(d)
    };

    let root_idx = objects.len();
    objects.push(PlistValue::Boolean(false));

    let fmt_ver_uid = add(&mut objects, PlistValue::Integer(2.into()));
    let url_cls = add(&mut objects, make_class("NSURL", &["NSURL", "NSObject"]));
    let url_rel = add(
        &mut objects,
        PlistValue::String(percent_encode_file_url(&abs_bundle_path)),
    );
    let mut url_dict = PlistDict::new();
    url_dict.insert("$class".to_string(), PlistValue::Uid(url_cls));
    url_dict.insert("NS.base".to_string(), PlistValue::Uid(PlistUid::new(0)));
    url_dict.insert("NS.relative".to_string(), PlistValue::Uid(url_rel));
    let url_uid = add(&mut objects, PlistValue::Dictionary(url_dict));

    let nsarr_cls = add(
        &mut objects,
        make_class("NSArray", &["NSArray", "NSObject"]),
    );
    let nsmarr_cls = add(
        &mut objects,
        make_class("NSMutableArray", &["NSMutableArray", "NSArray", "NSObject"]),
    );
    let nsset_cls = add(&mut objects, make_class("NSSet", &["NSSet", "NSObject"]));
    let id_cls = add(
        &mut objects,
        make_class("XCTTestIdentifier", &["XCTTestIdentifier", "NSObject"]),
    );
    let idset_cls = add(
        &mut objects,
        make_class(
            "XCTTestIdentifierSet",
            &["XCTTestIdentifierSet", "NSObject"],
        ),
    );

    let mut empty_arr_dict = PlistDict::new();
    empty_arr_dict.insert("$class".to_string(), PlistValue::Uid(nsarr_cls));
    empty_arr_dict.insert("NS.objects".to_string(), PlistValue::Array(Vec::new()));
    let empty_args_uid = add(&mut objects, PlistValue::Dictionary(empty_arr_dict));

    let mut add_id_set = |items: Option<&[String]>, is_skip: bool| -> PlistUid {
        let Some(items) = items else {
            return PlistUid::new(0);
        };
        let mut id_uids: Vec<PlistValue> = Vec::new();
        for raw in items {
            let clean = raw.trim().trim_end_matches("()");
            let parts: Vec<&str> = clean
                .split('/')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                continue;
            }
            let part_uids: Vec<PlistValue> = parts
                .iter()
                .map(|p| PlistValue::Uid(add(&mut objects, PlistValue::String((*p).to_string()))))
                .collect();
            let mut c_dict = PlistDict::new();
            c_dict.insert("$class".to_string(), PlistValue::Uid(nsarr_cls));
            c_dict.insert("NS.objects".to_string(), PlistValue::Array(part_uids));
            let c_uid = add(&mut objects, PlistValue::Dictionary(c_dict));

            if parts.len() == 1 {
                let mut d = PlistDict::new();
                d.insert("$class".to_string(), PlistValue::Uid(id_cls));
                d.insert("a".to_string(), PlistValue::Uid(PlistUid::new(0)));
                d.insert("c".to_string(), PlistValue::Uid(c_uid));
                d.insert("o".to_string(), PlistValue::Integer(3.into()));
                d.insert("oc".to_string(), PlistValue::Boolean(true));
                d.insert("ocm".to_string(), PlistValue::Boolean(true));
                id_uids.push(PlistValue::Uid(add(
                    &mut objects,
                    PlistValue::Dictionary(d),
                )));
            } else {
                let mut d_objc = PlistDict::new();
                d_objc.insert("$class".to_string(), PlistValue::Uid(id_cls));
                d_objc.insert("a".to_string(), PlistValue::Uid(empty_args_uid));
                d_objc.insert("c".to_string(), PlistValue::Uid(c_uid));
                d_objc.insert("o".to_string(), PlistValue::Integer(2.into()));
                d_objc.insert("ocm".to_string(), PlistValue::Boolean(true));
                id_uids.push(PlistValue::Uid(add(
                    &mut objects,
                    PlistValue::Dictionary(d_objc),
                )));
                if is_skip {
                    let mut d_swift = PlistDict::new();
                    d_swift.insert("$class".to_string(), PlistValue::Uid(id_cls));
                    d_swift.insert("a".to_string(), PlistValue::Uid(empty_args_uid));
                    d_swift.insert("c".to_string(), PlistValue::Uid(c_uid));
                    d_swift.insert("o".to_string(), PlistValue::Integer(6.into()));
                    d_swift.insert("ocm".to_string(), PlistValue::Boolean(true));
                    d_swift.insert("os".to_string(), PlistValue::Boolean(true));
                    id_uids.push(PlistValue::Uid(add(
                        &mut objects,
                        PlistValue::Dictionary(d_swift),
                    )));
                }
            }
        }
        let mut marr = PlistDict::new();
        marr.insert("$class".to_string(), PlistValue::Uid(nsmarr_cls));
        marr.insert("NS.objects".to_string(), PlistValue::Array(id_uids));
        let marr_uid = add(&mut objects, PlistValue::Dictionary(marr));

        let mut idset = PlistDict::new();
        idset.insert("$class".to_string(), PlistValue::Uid(idset_cls));
        idset.insert("identifiers".to_string(), PlistValue::Uid(marr_uid));
        add(&mut objects, PlistValue::Dictionary(idset))
    };

    let run_uid = add_id_set(tests_to_run, false);
    let skip_uid = add_id_set(tests_to_skip, true);

    let mut empty_set_dict = PlistDict::new();
    empty_set_dict.insert("$class".to_string(), PlistValue::Uid(nsset_cls));
    empty_set_dict.insert("NS.objects".to_string(), PlistValue::Array(Vec::new()));
    let empty_set_uid = add(&mut objects, PlistValue::Dictionary(empty_set_dict));

    let tag_cls = add(
        &mut objects,
        make_class("XCTTagSelection", &["XCTTagSelection", "NSObject"]),
    );
    let mut tags_skip_dict = PlistDict::new();
    tags_skip_dict.insert("$class".to_string(), PlistValue::Uid(tag_cls));
    tags_skip_dict.insert(
        "XCTTagSelectionIncludeXCTests".to_string(),
        PlistValue::Boolean(false),
    );
    tags_skip_dict.insert(
        "XCTTagSelectionMode".to_string(),
        PlistValue::Integer(1.into()),
    );
    tags_skip_dict.insert(
        "XCTTagSelectionTagSet".to_string(),
        PlistValue::Uid(empty_set_uid),
    );
    let tags_skip_uid = add(&mut objects, PlistValue::Dictionary(tags_skip_dict));

    let sel_cls = add(
        &mut objects,
        make_class("XCTTestSelection", &["XCTTestSelection", "NSObject"]),
    );
    let mut sel_dict = PlistDict::new();
    sel_dict.insert("$class".to_string(), PlistValue::Uid(sel_cls));
    sel_dict.insert("IdentifiersToRun".to_string(), PlistValue::Uid(run_uid));
    sel_dict.insert("IdentifiersToSkip".to_string(), PlistValue::Uid(skip_uid));
    sel_dict.insert("TagsToRun".to_string(), PlistValue::Uid(PlistUid::new(0)));
    sel_dict.insert("TagsToSkip".to_string(), PlistValue::Uid(tags_skip_uid));
    let sel_uid = add(&mut objects, PlistValue::Dictionary(sel_dict));

    let uuid_cls = add(&mut objects, make_class("NSUUID", &["NSUUID", "NSObject"]));
    let mut uuid_dict = PlistDict::new();
    uuid_dict.insert("$class".to_string(), PlistValue::Uid(uuid_cls));
    uuid_dict.insert(
        "NS.uuidbytes".to_string(),
        PlistValue::Data(vec![
            0x78, 0x63, 0x6c, 0x6f, 0x6f, 0x6d, 0x40, 0x01, 0x80, 0x02, 0x74, 0x65, 0x73, 0x74,
            0x00, 0x01,
        ]),
    );
    let uuid_uid = add(&mut objects, PlistValue::Dictionary(uuid_dict));

    let cfg_cls = add(
        &mut objects,
        make_class("XCTestConfiguration", &["XCTestConfiguration", "NSObject"]),
    );
    let mut root_cfg = PlistDict::new();
    root_cfg.insert("$class".to_string(), PlistValue::Uid(cfg_cls));
    root_cfg.insert("formatVersion".to_string(), PlistValue::Uid(fmt_ver_uid));
    root_cfg.insert("testBundleURL".to_string(), PlistValue::Uid(url_uid));
    root_cfg.insert("testSelection".to_string(), PlistValue::Uid(sel_uid));
    root_cfg.insert("testIdentifiersToRun".to_string(), PlistValue::Uid(run_uid));
    root_cfg.insert(
        "testIdentifiersToSkip".to_string(),
        PlistValue::Uid(skip_uid),
    );
    root_cfg.insert("reportResultsToIDE".to_string(), PlistValue::Boolean(false));
    root_cfg.insert("testsDrivenByIDE".to_string(), PlistValue::Boolean(false));
    root_cfg.insert("sessionIdentifier".to_string(), PlistValue::Uid(uuid_uid));
    objects[root_idx] = PlistValue::Dictionary(root_cfg);

    let mut top = PlistDict::new();
    top.insert(
        "root".to_string(),
        PlistValue::Uid(PlistUid::new(root_idx as u64)),
    );

    let mut archive = PlistDict::new();
    archive.insert("$version".to_string(), PlistValue::Integer(100_000.into()));
    archive.insert(
        "$archiver".to_string(),
        PlistValue::String("NSKeyedArchiver".to_string()),
    );
    archive.insert("$top".to_string(), PlistValue::Dictionary(top));
    archive.insert("$objects".to_string(), PlistValue::Array(objects));

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    plist::to_file_binary(out_path, &PlistValue::Dictionary(archive))
        .with_context(|| format!("writing .xctestconfiguration to {}", out_path.display()))?;
    Ok(())
}

/// Canonical crash / launch-failure console marker classifier shared by `xcloom-direct` and
/// `xcloom-cli` direct test runners.
pub fn console_indicates_crash_or_launch_failure(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("fatal error:")
        || lower.contains("security policy issue")
        || lower.contains("broken signature")
        || lower.contains("code signature invalid")
        || lower.contains("dyld:")
        || lower.contains("library not loaded:")
        || lower.contains("dlopen(")
        || lower.contains("segmentation fault")
        || lower.contains("abort trap")
        || lower.contains("terminated due to signal")
        || lower.contains("exc_bad_access")
        || lower.contains("sigabrt")
        || lower.contains("sigsegv")
        || lower.contains("sigtrap")
        || lower.contains("sigill")
        || lower.contains("sigbus")
}

/// Structured status file written atomically by XCLoom's hosted iOS Simulator inject dylibs
/// (`libxcloom-xctest-inject-*.dylib` and `libxcloom-st-inject-*.dylib`) before calling `exit()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedTestStatus {
    pub runner: String,
    pub completed: bool,
    #[serde(default)]
    pub passed: usize,
    #[serde(default)]
    pub failed: usize,
    #[serde(default)]
    pub skipped: usize,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_error: Option<String>,
}

/// Classified execution outcome of a hosted iOS Simulator `simctl launch --console` pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedLaunchOutcome {
    pub succeeded: bool,
    pub exit_code: Option<i32>,
    pub crashed_or_fatal: bool,
    pub is_swift_testing_no_match: bool,
}

/// Read the bounded structured status JSON written by a hosted inject dylib, if present.
pub fn read_hosted_test_status(path: &Path) -> Option<HostedTestStatus> {
    let bytes = read_bounded_regular_bytes(path, 64 * 1024, None).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Classify a hosted iOS Simulator `simctl launch --console` run using BOTH the structured status
/// file AND console output counts/crash markers. NEVER treats `simctl launch --console`'s exit
/// code `0` as proof of success when the status file is absent/incomplete or reports failures.
pub fn classify_hosted_launch_outcome(
    simctl_succeeded: bool,
    status: Option<&HostedTestStatus>,
    console_failed: usize,
    console_indicates_crash: bool,
) -> HostedLaunchOutcome {
    if !simctl_succeeded {
        return HostedLaunchOutcome {
            succeeded: false,
            exit_code: None,
            crashed_or_fatal: true,
            is_swift_testing_no_match: false,
        };
    }
    let Some(st) = status.filter(|s| s.completed) else {
        return HostedLaunchOutcome {
            succeeded: false,
            exit_code: None,
            crashed_or_fatal: true,
            is_swift_testing_no_match: false,
        };
    };
    if st.load_error.is_some() {
        return HostedLaunchOutcome {
            succeeded: false,
            exit_code: Some(st.exit_code),
            crashed_or_fatal: true,
            is_swift_testing_no_match: false,
        };
    }
    let is_st_no_match = st.runner == "swift-testing"
        && st.exit_code == crate::direct_macos::SWIFT_TESTING_NO_MATCH_EXIT_CODE
        && st.failed == 0
        && console_failed == 0;
    if is_st_no_match {
        return HostedLaunchOutcome {
            succeeded: false,
            exit_code: Some(st.exit_code),
            crashed_or_fatal: false,
            is_swift_testing_no_match: true,
        };
    }
    let failed = st.exit_code != 0 || st.failed > 0 || console_failed > 0;
    HostedLaunchOutcome {
        succeeded: !failed,
        exit_code: Some(if failed && st.exit_code == 0 {
            1
        } else {
            st.exit_code
        }),
        crashed_or_fatal: failed && console_indicates_crash,
        is_swift_testing_no_match: false,
    }
}
