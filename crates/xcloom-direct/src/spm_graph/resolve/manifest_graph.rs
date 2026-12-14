//! SwiftPM `Package.swift` manifest graph extraction (declarative JSON and structural fallback).

use super::super::declarative::{
    extract_balanced, extract_balanced_parens, extract_named_string_arg, extract_string_literals,
    find_top_level_named_arg, for_each_top_level_byte, split_top_level_commas,
    try_parse_declarative_package_swift_inner, unquote_swift_string,
};
use super::super::graph::{
    is_spm_condition_active_opt, normalize_spm_identity, parse_swift_version_tuple,
    select_active_package_swift_file,
};
use crate::pbxproj_build::SpmTargetPaths;
use crate::spm_macros::{extract_balanced_calls, strip_swift_comments};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::spm_graph) enum ManifestTargetKind {
    Regular,
    Executable,
    Test,
    Binary,
    System,
    Macro,
    Plugin,
}

#[derive(Debug, Clone)]
pub(in crate::spm_graph) enum ManifestTargetDep {
    Target(String),
    Product {
        product_name: String,
        package_ref: String,
    },
    ByName(String),
}

#[derive(Debug, Clone)]
pub(in crate::spm_graph) enum ManifestPluginUsage {
    LocalPlugin(String),
    PackagePlugin {
        plugin_name: String,
        package_ref: String,
    },
}

#[derive(Debug, Clone)]
pub(in crate::spm_graph) struct ManifestTargetInfo {
    pub(in crate::spm_graph) name: String,
    pub(in crate::spm_graph) kind: ManifestTargetKind,
    pub(in crate::spm_graph) custom_path: Option<String>,
    pub(in crate::spm_graph) paths: SpmTargetPaths,
    pub(in crate::spm_graph) local_binary_path: Option<String>,
    pub(in crate::spm_graph) deps: Vec<ManifestTargetDep>,
    pub(in crate::spm_graph) plugin_usages: Vec<ManifestPluginUsage>,
}

#[derive(Debug, Clone, Default)]
pub(in crate::spm_graph) struct ParsedManifestGraph {
    pub(in crate::spm_graph) package_name_ident: Option<String>,
    pub(in crate::spm_graph) local_deps: BTreeMap<String, PathBuf>,
    pub(in crate::spm_graph) remote_deps: BTreeMap<String, String>,
    pub(in crate::spm_graph) products: BTreeMap<String, Vec<String>>,
    pub(in crate::spm_graph) dynamic_products: BTreeSet<String>,
    pub(in crate::spm_graph) static_products: BTreeSet<String>,
    pub(in crate::spm_graph) targets: BTreeMap<String, ManifestTargetInfo>,
}

fn normalize_lexical_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
pub(in crate::spm_graph) fn parse_declarative_json_to_graph(
    val: &serde_json::Value,
    pkg_dir: &Path,
) -> ParsedManifestGraph {
    parse_declarative_json_to_graph_for_platform_and_config(val, pkg_dir, None, None)
}

#[cfg(test)]
pub(in crate::spm_graph) fn parse_declarative_json_to_graph_with_config(
    val: &serde_json::Value,
    pkg_dir: &Path,
    platform: Option<ApplePlatform>,
    is_debug: Option<bool>,
) -> ParsedManifestGraph {
    parse_declarative_json_to_graph_for_platform_and_config(val, pkg_dir, platform, is_debug)
}

fn parse_declarative_json_to_graph_for_platform_and_config(
    val: &serde_json::Value,
    pkg_dir: &Path,
    platform: Option<ApplePlatform>,
    is_debug: Option<bool>,
) -> ParsedManifestGraph {
    let default_traits = super::super::graph::parse_default_traits(val);
    let mut graph = ParsedManifestGraph {
        package_name_ident: val
            .get("name")
            .and_then(|v| v.as_str())
            .map(normalize_spm_identity)
            .filter(|s| !s.is_empty()),
        ..Default::default()
    };

    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_array()) {
        for dep in deps {
            if let Some(fs_obj) = dep
                .get("fileSystem")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                if let Some(rel) = fs_obj.get("path").and_then(|v| v.as_str()) {
                    let joined = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        pkg_dir.join(rel)
                    };
                    let full = normalize_lexical_path(&joined);
                    if let Some(id) = fs_obj
                        .get("identity")
                        .and_then(|v| v.as_str())
                        .map(normalize_spm_identity)
                        .filter(|s| !s.is_empty())
                    {
                        graph.local_deps.insert(id, full.clone());
                    }
                    if let Some(alias) = fs_obj
                        .get("nameForTargetDependencyResolutionOnly")
                        .and_then(|v| v.as_str())
                        .map(normalize_spm_identity)
                        .filter(|s| !s.is_empty())
                    {
                        graph.local_deps.insert(alias, full.clone());
                    }
                    if let Some(base_id) = full
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(normalize_spm_identity)
                        .filter(|s| !s.is_empty())
                    {
                        graph.local_deps.entry(base_id).or_insert(full);
                    }
                }
            } else if let Some(sc_obj) = dep
                .get("sourceControl")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let loc = sc_obj
                    .get("location")
                    .and_then(|l| l.get("remote"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|o| o.get("urlString"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let url_id = normalize_spm_identity(loc);
                let ident = sc_obj
                    .get("identity")
                    .and_then(|v| v.as_str())
                    .map(normalize_spm_identity)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| url_id.clone());
                let canonical = if !url_id.is_empty() {
                    url_id
                } else {
                    ident.clone()
                };
                if !ident.is_empty() {
                    graph.remote_deps.insert(ident, canonical.clone());
                }
                if let Some(alias) = sc_obj
                    .get("nameForTargetDependencyResolutionOnly")
                    .and_then(|v| v.as_str())
                    .map(normalize_spm_identity)
                    .filter(|s| !s.is_empty())
                {
                    graph.remote_deps.insert(alias, canonical.clone());
                }
                if !canonical.is_empty() {
                    graph.remote_deps.insert(canonical.clone(), canonical);
                }
            }
        }
    }

    if let Some(prods) = val.get("products").and_then(|v| v.as_array()) {
        for p in prods {
            let Some(pname) = p.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let tlist: Vec<String> = p
                .get("targets")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            match p
                .get("type")
                .and_then(|t| t.get("library"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
            {
                Some("dynamic") => {
                    graph.dynamic_products.insert(pname.to_string());
                }
                Some("static") => {
                    graph.static_products.insert(pname.to_string());
                }
                _ => {}
            }
            graph
                .products
                .entry(pname.to_string())
                .or_default()
                .extend(tlist);
        }
    }

    if let Some(targets_arr) = val.get("targets").and_then(|v| v.as_array()) {
        for tobj in targets_arr {
            let Some(tn) = tobj.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let kind = match tobj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("regular")
            {
                "executable" => ManifestTargetKind::Executable,
                "test" => ManifestTargetKind::Test,
                "binary" => ManifestTargetKind::Binary,
                "system" => ManifestTargetKind::System,
                "macro" => ManifestTargetKind::Macro,
                "plugin" => ManifestTargetKind::Plugin,
                _ => ManifestTargetKind::Regular,
            };
            let local_binary_path = tobj
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let mut deps = Vec::new();
            if let Some(tdeps) = tobj.get("dependencies").and_then(|v| v.as_array()) {
                for d in tdeps {
                    if let Some(arr) = d.get("target").and_then(|v| v.as_array()) {
                        if !is_spm_condition_active_opt(
                            arr.get(1),
                            platform,
                            is_debug,
                            Some(&default_traits),
                        ) {
                            continue;
                        }
                        if let Some(dn) = arr.first().and_then(|v| v.as_str()) {
                            deps.push(ManifestTargetDep::Target(dn.to_string()));
                        }
                    } else if let Some(arr) = d.get("product").and_then(|v| v.as_array()) {
                        if !is_spm_condition_active_opt(
                            arr.get(3),
                            platform,
                            is_debug,
                            Some(&default_traits),
                        ) {
                            continue;
                        }
                        if let (Some(pn), Some(pkg_ref)) = (
                            arr.first().and_then(|v| v.as_str()),
                            arr.get(1).and_then(|v| v.as_str()),
                        ) {
                            deps.push(ManifestTargetDep::Product {
                                product_name: pn.to_string(),
                                package_ref: pkg_ref.to_string(),
                            });
                        }
                    } else if let Some(arr) = d.get("byName").and_then(|v| v.as_array()) {
                        if !is_spm_condition_active_opt(
                            arr.get(1),
                            platform,
                            is_debug,
                            Some(&default_traits),
                        ) {
                            continue;
                        }
                        if let Some(bn) = arr.first().and_then(|v| v.as_str()) {
                            deps.push(ManifestTargetDep::ByName(bn.to_string()));
                        }
                    }
                }
            }
            let mut plugin_usages = Vec::new();
            if let Some(usages) = tobj.get("pluginUsages").and_then(|v| v.as_array()) {
                for u in usages {
                    if let Some(arr) = u.get("plugin").and_then(|v| v.as_array()) {
                        let pname = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                        if pname.is_empty() {
                            continue;
                        }
                        if let Some(pkg_ref) = arr.get(1).and_then(|v| v.as_str()) {
                            plugin_usages.push(ManifestPluginUsage::PackagePlugin {
                                plugin_name: pname.to_string(),
                                package_ref: pkg_ref.to_string(),
                            });
                        } else {
                            plugin_usages.push(ManifestPluginUsage::LocalPlugin(pname.to_string()));
                        }
                    }
                }
            }
            let custom_path = tobj
                .get("path")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            graph.targets.insert(
                tn.to_string(),
                ManifestTargetInfo {
                    name: tn.to_string(),
                    paths: SpmTargetPaths::from_dump(tobj),
                    kind,
                    custom_path,
                    local_binary_path,
                    deps,
                    plugin_usages,
                },
            );
        }
    }

    graph
}

fn collect_simple_array_let_bindings(clean: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    let bytes = clean.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let kw_len = if bytes[idx..].starts_with(b"let ") || bytes[idx..].starts_with(b"var ") {
            4
        } else {
            idx += 1;
            continue;
        };
        let prev_ok = idx == 0 || matches!(bytes[idx - 1], b'\n' | b'\r' | b' ' | b'\t' | b';');
        if !prev_ok {
            idx += 1;
            continue;
        }
        let mut p = idx + kw_len;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        let nstart = p;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
            p += 1;
        }
        let vname = &clean[nstart..p];
        if vname.is_empty() || vname == "package" {
            idx = p;
            continue;
        }
        let mut br = 0usize;
        let mut eq = None;
        while p < bytes.len() {
            match bytes[p] {
                b'[' => br += 1,
                b']' => br = br.saturating_sub(1),
                b'=' if br == 0 => {
                    eq = Some(p);
                    p += 1;
                    break;
                }
                b'\n' if br == 0 => break,
                _ => {}
            }
            p += 1;
        }
        let Some(_) = eq else {
            idx = p;
            continue;
        };
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < bytes.len()
            && bytes[p] == b'['
            && let Some(inner) = extract_balanced(&clean[p + 1..], b'[', b']')
        {
            vars.insert(vname.to_string(), format!("[{inner}]"));
            idx = p + 1 + inner.len() + 1;
            continue;
        }
        idx = p;
    }
    vars
}

fn split_structural_top_level_plus(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    for_each_top_level_byte(expr, 0, |i, ch| {
        if ch == b'+' {
            parts.push(expr[start..i].trim());
            start = i + 1;
        }
        None
    });
    parts.push(expr[start..].trim());
    parts
}

/// Normalize a zero-arg Swift helper call like `packageTargets( )` to `packageTargets()`.
fn normalize_zero_arg_call_key(expr: &str) -> Option<String> {
    let t = expr.trim();
    let open = t.find('(')?;
    let close = t.strip_suffix(')')?;
    let name = t[..open].trim();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let inside = &close[open + 1..];
    if inside.trim().is_empty() {
        Some(format!("{name}()"))
    } else {
        None
    }
}

/// Strip leading `#if ...` / `#elseif ...` / `#else` / `#endif` compiler directive lines from a
/// comma-separated Swift array item so targets/products guarded by `#if` inside arrays parse cleanly.
fn trim_leading_swift_directives(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if !t.starts_with('#') {
            return t;
        }
        match t.find('\n') {
            Some(nl) => s = &t[nl + 1..],
            None => return "",
        }
    }
}

/// Extract a statement-ending expression starting at `start` (stops at top-level `\n` or `;`).
fn extract_statement_rhs(src: &str, start: usize) -> &str {
    let mut end = src.len();
    for_each_top_level_byte(src, start, |i, ch| {
        if matches!(ch, b'\n' | b';') {
            end = i;
            return Some(usize::MAX);
        }
        None
    });
    src[start..end].trim()
}

/// Collect appended chunks for a local mutable array variable `vname` inside a Swift function body
/// (supporting `vname.append(elem)`, `vname.append(contentsOf: [...])`, and `vname += [...]`).
fn collect_var_array_mutations(
    body: &str,
    vname: &str,
    local_vars: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut chunks = Vec::new();
    let append_needle = format!("{vname}.append(");
    for arg in extract_balanced_calls(body, &append_needle) {
        let trimmed = arg.trim();
        if let Some(rest) = trimmed.strip_prefix("contentsOf:") {
            if let Some(inner) = resolve_structural_array_inner(rest.trim(), local_vars) {
                let c = inner.trim().trim_end_matches(',');
                if !c.is_empty() {
                    chunks.push(c.to_string());
                }
            }
        } else if !trimmed.is_empty() {
            chunks.push(trimmed.trim_end_matches(',').to_string());
        }
    }

    // Also scan `vname += <expr>` statements outside string literals.
    let bytes = body.as_bytes();
    let vbytes = vname.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i + vbytes.len() < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(vbytes) {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let mut p = i + vbytes.len();
            let next_ok =
                p >= bytes.len() || !(bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_');
            if prev_ok && next_ok {
                while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                    p += 1;
                }
                if p + 1 < bytes.len() && bytes[p] == b'+' && bytes[p + 1] == b'=' {
                    p += 2;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    let rhs = extract_statement_rhs(body, p);
                    if let Some(inner) = resolve_structural_array_inner(rhs, local_vars) {
                        let c = inner.trim().trim_end_matches(',');
                        if !c.is_empty() {
                            chunks.push(c.to_string());
                        }
                    }
                    i = p + rhs.len();
                    continue;
                }
            }
        }
        i += 1;
    }
    chunks
}

/// Evaluate a zero-arg Swift helper function body into an array expression string `"[...]"`,
/// supporting `return [...]`, `var x: [...] = [...]` + `.append(...)` / `+= [...]` + `return x`,
/// and implicit single-expression `[...]` returns.
fn evaluate_zero_arg_array_helper_body(
    body: &str,
    outer_vars: &BTreeMap<String, String>,
) -> Option<String> {
    let mut local_vars = outer_vars.clone();
    local_vars.extend(collect_simple_array_let_bindings(body));

    // Find top-level `return <expr>` statements in `body` (outside string literals and nested blocks).
    let bytes = body.as_bytes();
    let mut return_exprs: Vec<&str> = Vec::new();
    for_each_top_level_byte(body, 0, |i, _| {
        if !bytes[i..].starts_with(b"return") {
            return None;
        }
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let after = i + "return".len();
        let next_ok = after < bytes.len() && bytes[after].is_ascii_whitespace();
        if prev_ok && next_ok {
            let mut p = after;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let expr = extract_statement_rhs(body, p);
            if !expr.is_empty() {
                return_exprs.push(expr);
            }
            return Some(p + expr.len());
        }
        None
    });

    if !return_exprs.is_empty() {
        let mut combined_chunks: Vec<String> = Vec::new();
        let mut saw_any = false;
        for expr in return_exprs {
            if let Some(inner) = resolve_structural_array_inner(expr, &local_vars) {
                saw_any = true;
                let c = inner.trim().trim_end_matches(',');
                if !c.is_empty() {
                    combined_chunks.push(c.to_string());
                }
                // If returning a local variable (e.g. `return targets`), also include any
                // `targets.append(...)` / `targets.append(contentsOf: ...)` / `targets += [...]`
                // mutations performed in the function body.
                let trimmed = expr.trim();
                if trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && local_vars.contains_key(trimmed)
                {
                    combined_chunks.extend(collect_var_array_mutations(body, trimmed, &local_vars));
                }
            }
        }
        if saw_any {
            return Some(format!("[{}]", combined_chunks.join(", ")));
        }
        return None;
    }

    // Swift single-expression implicit return (e.g. `func packageProducts() -> [Product] { [...] }`).
    let trimmed_body = body.trim();
    if let Some(inner) = resolve_structural_array_inner(trimmed_body, &local_vars) {
        return Some(format!("[{inner}]"));
    }
    None
}

/// Discover zero-arg Swift helper functions (e.g. `func packageProducts() -> [Product]`,
/// `func packageTargets() -> [Target]`) and merge their resolved array literals into `vars` under
/// key `"<name>()"`. Runs two passes so chained helper functions resolve cleanly.
fn merge_zero_arg_array_helper_functions(clean: &str, vars: &mut BTreeMap<String, String>) {
    let mut raw_helpers: Vec<(String, &str)> = Vec::new();
    let bytes = clean.as_bytes();
    let mut idx = 0usize;
    let mut in_str = false;
    while idx < bytes.len() {
        if in_str {
            if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                idx += 2;
                continue;
            }
            if bytes[idx] == b'"' {
                in_str = false;
            }
            idx += 1;
            continue;
        }
        if bytes[idx] == b'"' {
            in_str = true;
            idx += 1;
            continue;
        }
        if bytes[idx..].starts_with(b"func") {
            let prev_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let after_kw = idx + 4;
            let next_ok = after_kw < bytes.len() && bytes[after_kw].is_ascii_whitespace();
            if prev_ok && next_ok {
                let mut p = after_kw;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                let nstart = p;
                while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
                    p += 1;
                }
                let fname = &clean[nstart..p];
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if !fname.is_empty()
                    && p < bytes.len()
                    && bytes[p] == b'('
                    && let Some(params) = extract_balanced_parens(&clean[p + 1..])
                {
                    let after_params = p + 1 + params.len() + 1;
                    if params.trim().is_empty() {
                        // Advance past optional return type (`-> [Target]`) to opening `{`.
                        let mut q = after_params;
                        let mut brace_pos = None;
                        while q < bytes.len() {
                            match bytes[q] {
                                b'{' => {
                                    brace_pos = Some(q);
                                    break;
                                }
                                b';' => break,
                                _ => q += 1,
                            }
                        }
                        if let Some(bp) = brace_pos
                            && let Some(body) = extract_balanced(&clean[bp + 1..], b'{', b'}')
                        {
                            raw_helpers.push((format!("{fname}()"), body));
                            idx = bp + 1 + body.len() + 1;
                            continue;
                        }
                    }
                }
            }
        }
        idx += 1;
    }

    // Two passes allow helper A to reference helper B regardless of declaration order.
    for _ in 0..2 {
        let snapshot = vars.clone();
        let mut changed = false;
        for (key, body) in &raw_helpers {
            if let Some(resolved) = evaluate_zero_arg_array_helper_body(body, &snapshot)
                && vars.get(key).map(String::as_str) != Some(resolved.as_str())
            {
                vars.insert(key.clone(), resolved);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn resolve_structural_array_inner(
    raw_expr: &str,
    vars: &BTreeMap<String, String>,
) -> Option<String> {
    let mut resolved_chunks: Vec<String> = Vec::new();
    let mut saw_any_array = false;
    for term in split_structural_top_level_plus(raw_expr) {
        let t = term.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix('[')
            && let Some(inner) = extract_balanced(rest, b'[', b']')
        {
            saw_any_array = true;
            let trimmed = inner.trim().trim_end_matches(',');
            if !trimmed.is_empty() {
                resolved_chunks.push(trimmed.to_string());
            }
            continue;
        }
        let lookup = vars
            .get(t)
            .or_else(|| normalize_zero_arg_call_key(t).and_then(|k| vars.get(&k)));
        if let Some(bound) = lookup
            && let Some(rest) = bound.trim().strip_prefix('[')
            && let Some(inner) = extract_balanced(rest, b'[', b']')
        {
            saw_any_array = true;
            let trimmed = inner.trim().trim_end_matches(',');
            if !trimmed.is_empty() {
                resolved_chunks.push(trimmed.to_string());
            }
        }
    }
    if saw_any_array {
        Some(resolved_chunks.join(", "))
    } else {
        None
    }
}

fn is_structural_dep_active_for_platform(
    body: &str,
    vars: &BTreeMap<String, String>,
    platform: Option<ApplePlatform>,
    is_debug: Option<bool>,
) -> bool {
    let Some(cond) = super::super::declarative::parse_optional_condition_arg(body, vars) else {
        return true;
    };
    // Structural fallback parsing does not extract `Package.traits` defaults, so pass `None`
    // to keep trait-gated dependencies active (fail closed) while still filtering on `platformNames`
    // and `config`.
    is_spm_condition_active_opt(Some(&cond), platform, is_debug, None)
}

fn parse_structural_target_deps(
    body: &str,
    vars: &BTreeMap<String, String>,
    platform: Option<ApplePlatform>,
    is_debug: Option<bool>,
) -> Vec<ManifestTargetDep> {
    let mut deps = Vec::new();
    let Some(raw_deps) = find_top_level_named_arg(body, "dependencies") else {
        return deps;
    };
    let Some(arr_inner) = resolve_structural_array_inner(raw_deps, vars) else {
        return deps;
    };
    for item in split_top_level_commas(&arr_inner) {
        let it = item.trim();
        if it.is_empty() {
            continue;
        }
        if let Some(s) = unquote_swift_string(it) {
            deps.push(ManifestTargetDep::ByName(s));
        } else if let Some(rest) = it.strip_prefix(".target(") {
            if let Some(b) = extract_balanced_parens(rest)
                && is_structural_dep_active_for_platform(b, vars, platform, is_debug)
                && let Some(dn) = extract_named_string_arg(b, "name")
            {
                deps.push(ManifestTargetDep::Target(dn));
            }
        } else if let Some(rest) = it.strip_prefix(".byName(") {
            if let Some(b) = extract_balanced_parens(rest)
                && is_structural_dep_active_for_platform(b, vars, platform, is_debug)
                && let Some(dn) = extract_named_string_arg(b, "name")
            {
                deps.push(ManifestTargetDep::ByName(dn));
            }
        } else if let Some(rest) = it.strip_prefix(".product(")
            && let Some(b) = extract_balanced_parens(rest)
            && is_structural_dep_active_for_platform(b, vars, platform, is_debug)
            && let (Some(pn), Some(pk)) = (
                extract_named_string_arg(b, "name"),
                extract_named_string_arg(b, "package"),
            )
        {
            deps.push(ManifestTargetDep::Product {
                product_name: pn,
                package_ref: pk,
            });
        }
    }
    deps
}

fn parse_structural_plugin_usages(
    body: &str,
    vars: &BTreeMap<String, String>,
) -> Vec<ManifestPluginUsage> {
    let mut usages = Vec::new();
    let Some(raw_plugins) = find_top_level_named_arg(body, "plugins") else {
        return usages;
    };
    let Some(arr_inner) = resolve_structural_array_inner(raw_plugins, vars) else {
        return usages;
    };
    for item in split_top_level_commas(&arr_inner) {
        let it = item.trim();
        if it.is_empty() {
            continue;
        }
        if let Some(s) = unquote_swift_string(it) {
            usages.push(ManifestPluginUsage::LocalPlugin(s));
        } else if let Some(rest) = it.strip_prefix(".plugin(")
            && let Some(b) = extract_balanced_parens(rest)
            && let Some(pn) = extract_named_string_arg(b, "name")
        {
            if let Some(pk) = extract_named_string_arg(b, "package") {
                usages.push(ManifestPluginUsage::PackagePlugin {
                    plugin_name: pn,
                    package_ref: pk,
                });
            } else {
                usages.push(ManifestPluginUsage::LocalPlugin(pn));
            }
        }
    }
    usages
}

fn parse_structural_products_from_array(
    arr_inner: &str,
    vars: &BTreeMap<String, String>,
    out: &mut BTreeMap<String, Vec<String>>,
    dynamic_out: &mut BTreeSet<String>,
    static_out: &mut BTreeSet<String>,
) {
    for item in split_top_level_commas(arr_inner) {
        let t = trim_leading_swift_directives(item.trim());
        let Some(rest) = t.strip_prefix('.') else {
            continue;
        };
        let Some(open) = rest.find('(') else {
            continue;
        };
        let kind = rest[..open].trim();
        if !matches!(kind, "library" | "executable" | "plugin") {
            continue;
        }
        let Some(body) = extract_balanced_parens(&rest[open + 1..]) else {
            continue;
        };
        let Some(pname) = extract_named_string_arg(body, "name") else {
            continue;
        };
        if kind == "library"
            && let Some(ty) = find_top_level_named_arg(body, "type").map(str::trim)
        {
            if ty.ends_with(".dynamic") {
                dynamic_out.insert(pname.clone());
            } else if ty.ends_with(".static") {
                static_out.insert(pname.clone());
            }
        }
        let tlist = find_top_level_named_arg(body, "targets")
            .and_then(|tr| resolve_structural_array_inner(tr, vars))
            .map(|inner| extract_string_literals(&inner))
            .unwrap_or_default();
        out.entry(pname).or_default().extend(tlist);
    }
}

fn parse_structural_targets_from_array(
    arr_inner: &str,
    vars: &BTreeMap<String, String>,
    platform: Option<ApplePlatform>,
    is_debug: Option<bool>,
    out: &mut BTreeMap<String, ManifestTargetInfo>,
) {
    for item in split_top_level_commas(arr_inner) {
        let t = trim_leading_swift_directives(item.trim());
        let Some(rest) = t.strip_prefix('.') else {
            continue;
        };
        let Some(open) = rest.find('(') else {
            continue;
        };
        let kind = match rest[..open].trim() {
            "target" => ManifestTargetKind::Regular,
            "executableTarget" => ManifestTargetKind::Executable,
            "testTarget" => ManifestTargetKind::Test,
            "binaryTarget" => ManifestTargetKind::Binary,
            "systemLibrary" => ManifestTargetKind::System,
            "macro" => ManifestTargetKind::Macro,
            "plugin" => ManifestTargetKind::Plugin,
            _ => continue,
        };
        let Some(body) = extract_balanced_parens(&rest[open + 1..]) else {
            continue;
        };
        let Some(tname) = extract_named_string_arg(body, "name") else {
            continue;
        };
        let custom_path = extract_named_string_arg(body, "path")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let local_binary_path = if kind == ManifestTargetKind::Binary {
            custom_path.clone()
        } else {
            None
        };
        let deps = parse_structural_target_deps(body, vars, platform, is_debug);
        let plugin_usages = parse_structural_plugin_usages(body, vars);
        out.insert(
            tname.clone(),
            ManifestTargetInfo {
                name: tname,
                paths: SpmTargetPaths::from_call(body),
                kind,
                custom_path,
                local_binary_path,
                deps,
                plugin_usages,
            },
        );
    }
}

/// Find the byte offset of a word-bounded `Package(` call outside Swift string literals
/// (matching `Package(` and `PackageDescription.Package(`, but rejecting `MyPackage(`).
fn find_word_bounded_package_call(clean: &str) -> Option<usize> {
    let bytes = clean.as_bytes();
    let needle = b"Package(";
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Index `.binaryTarget(name: ...)` declarations that live in dynamic target variables/branches
/// (e.g. Signal `ringrtc/Package.swift` `targets: [ ... ] + binaryTargets`) into `graph.targets`
/// so reachable targets depending on those binary targets resolve cleanly without pulling in
/// unreferenced `.testTarget` package dependencies like `Nimble`.
fn index_dynamic_binary_targets(
    clean: &str,
    pkg_dir: &Path,
    targets: &mut BTreeMap<String, ManifestTargetInfo>,
) {
    let mut by_name: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
    for body in extract_balanced_calls(clean, ".binaryTarget(") {
        let Some(tname) = extract_named_string_arg(body, "name") else {
            continue;
        };
        let entry = by_name.entry(tname).or_default();
        if extract_named_string_arg(body, "url").is_some() {
            entry.0 = true;
        }
        if let Some(p) = extract_named_string_arg(body, "path")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            && !entry.1.contains(&p)
        {
            entry.1.push(p);
        }
    }
    for (tname, (has_url, local_paths)) in by_name {
        if targets.contains_key(&tname) {
            continue;
        }
        let existing_local = local_paths
            .iter()
            .find(|rel| pkg_dir.join(rel).is_dir())
            .cloned();
        let local_binary_path = if existing_local.is_some() {
            existing_local
        } else if has_url {
            None
        } else {
            local_paths.into_iter().next()
        };
        targets.insert(
            tname.clone(),
            ManifestTargetInfo {
                name: tname,
                kind: ManifestTargetKind::Binary,
                paths: Default::default(),
                custom_path: local_binary_path.clone(),
                local_binary_path,
                deps: Vec::new(),
                plugin_usages: Vec::new(),
            },
        );
    }
}

/// Structural manifest parser used when `try_parse_declarative_package_swift` declines a manifest
/// (e.g. packages containing `.plugin(...)`, `.macro(...)`, `package.dependencies.append(...)`,
/// `#if`, or versioned `Package@swift-*.swift`). Extracts exact product -> target -> dependency
/// edges so preflight only inspects the reachable closure and skips unreferenced command/DocC
/// plugins and unreferenced binary tools.
#[cfg(test)]
pub(in crate::spm_graph) fn parse_manifest_graph_structural(
    raw: &str,
    pkg_dir: &Path,
) -> ParsedManifestGraph {
    parse_manifest_graph_structural_for_platform_and_config(raw, pkg_dir, None, None)
}

fn parse_manifest_graph_structural_for_platform_and_config(
    raw: &str,
    pkg_dir: &Path,
    platform: Option<ApplePlatform>,
    is_debug: Option<bool>,
) -> ParsedManifestGraph {
    let clean = strip_swift_comments(raw);
    let mut vars = collect_simple_array_let_bindings(&clean);
    merge_zero_arg_array_helper_functions(&clean, &mut vars);
    let mut graph = ParsedManifestGraph::default();

    for body in extract_balanced_calls(&clean, ".package(") {
        if let Some(path_str) = extract_named_string_arg(body, "path") {
            let abs = pkg_dir.join(&path_str);
            let full = fs::canonicalize(&abs).unwrap_or(abs);
            if let Some(n) = extract_named_string_arg(body, "name") {
                let id = normalize_spm_identity(&n);
                if !id.is_empty() {
                    graph.local_deps.insert(id, full.clone());
                }
            }
            let base_id = full
                .file_name()
                .and_then(|s| s.to_str())
                .map(normalize_spm_identity)
                .unwrap_or_else(|| normalize_spm_identity(&path_str));
            if !base_id.is_empty() {
                graph.local_deps.entry(base_id).or_insert(full);
            }
        } else if let Some(url_str) = extract_named_string_arg(body, "url") {
            let url_id = normalize_spm_identity(&url_str);
            if !url_id.is_empty() {
                graph.remote_deps.insert(url_id.clone(), url_id.clone());
            }
            if let Some(n) = extract_named_string_arg(body, "name") {
                let nid = normalize_spm_identity(&n);
                if !nid.is_empty() {
                    graph.remote_deps.insert(
                        nid.clone(),
                        if !url_id.is_empty() {
                            url_id.clone()
                        } else {
                            nid
                        },
                    );
                }
            }
        }
    }

    if let Some(pkg_idx) = find_word_bounded_package_call(&clean)
        && let Some(pkg_body) = extract_balanced_parens(&clean[pkg_idx + "Package(".len()..])
    {
        graph.package_name_ident = extract_named_string_arg(pkg_body, "name")
            .map(|s| normalize_spm_identity(&s))
            .filter(|s| !s.is_empty());
        if let Some(prods_raw) = find_top_level_named_arg(pkg_body, "products")
            && let Some(inner) = resolve_structural_array_inner(prods_raw, &vars)
        {
            parse_structural_products_from_array(
                &inner,
                &vars,
                &mut graph.products,
                &mut graph.dynamic_products,
                &mut graph.static_products,
            );
        }
        if let Some(tgts_raw) = find_top_level_named_arg(pkg_body, "targets") {
            if let Some(inner) = resolve_structural_array_inner(tgts_raw, &vars) {
                parse_structural_targets_from_array(
                    &inner,
                    &vars,
                    platform,
                    is_debug,
                    &mut graph.targets,
                );
            }
            if split_structural_top_level_plus(tgts_raw).len() > 1
                || normalize_zero_arg_call_key(tgts_raw).is_some()
            {
                index_dynamic_binary_targets(&clean, pkg_dir, &mut graph.targets);
            }
        }
    }

    for body in extract_balanced_calls(&clean, "package.products.append(") {
        if let Some(inner) = resolve_structural_array_inner(body, &vars) {
            parse_structural_products_from_array(
                &inner,
                &vars,
                &mut graph.products,
                &mut graph.dynamic_products,
                &mut graph.static_products,
            );
        } else {
            parse_structural_products_from_array(
                body,
                &vars,
                &mut graph.products,
                &mut graph.dynamic_products,
                &mut graph.static_products,
            );
        }
    }
    for body in extract_balanced_calls(&clean, "package.targets.append(") {
        if let Some(inner) = resolve_structural_array_inner(body, &vars) {
            parse_structural_targets_from_array(
                &inner,
                &vars,
                platform,
                is_debug,
                &mut graph.targets,
            );
        } else {
            parse_structural_targets_from_array(
                body,
                &vars,
                platform,
                is_debug,
                &mut graph.targets,
            );
        }
        index_dynamic_binary_targets(&clean, pkg_dir, &mut graph.targets);
    }

    graph
}

pub(super) fn detect_host_swift_version_for_preflight() -> &'static str {
    static HOST_SWIFT_VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HOST_SWIFT_VERSION.get_or_init(|| {
        if let Ok(v) = std::env::var("XCLOOM_HOST_SWIFT_VERSION") {
            let trimmed = v.trim();
            if parse_swift_version_tuple(trimmed).is_some() {
                return trimmed.to_string();
            }
        }
        for bin in ["/usr/bin/swift", "swift"] {
            if let Ok(out) = std::process::Command::new(bin).arg("--version").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if parse_swift_version_tuple(&text).is_some() {
                    return text.lines().next().unwrap_or("6.0").trim().to_string();
                }
            }
        }
        "6.0".to_string()
    })
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct LoadManifestGraphOptions<'a> {
    pub(super) allow_untrusted_plugins: bool,
    pub(super) swift_version_hint: Option<&'a str>,
    pub(super) cache_dir: Option<&'a Path>,
    pub(super) developer_dir: Option<&'a Path>,
    pub(super) platform: Option<ApplePlatform>,
    pub(super) is_debug: Option<bool>,
}

#[cfg(test)]
pub(in crate::spm_graph) fn load_manifest_graph_for_swift_version_with_cache(
    pkg_dir: &Path,
    swift_version: &str,
    allow_untrusted_plugins: bool,
    cache_dir: Option<&Path>,
    developer_dir: Option<&Path>,
) -> Option<ParsedManifestGraph> {
    load_manifest_graph_for_swift_version_with_opts(
        pkg_dir,
        swift_version,
        LoadManifestGraphOptions {
            allow_untrusted_plugins,
            cache_dir,
            developer_dir,
            ..Default::default()
        },
    )
}

fn load_manifest_graph_for_swift_version_with_opts(
    pkg_dir: &Path,
    swift_version: &str,
    opts: LoadManifestGraphOptions<'_>,
) -> Option<ParsedManifestGraph> {
    let manifest_path = select_active_package_swift_file(pkg_dir, swift_version);
    if !manifest_path.is_file() {
        return None;
    }
    let raw_bytes =
        super::super::dump_package::read_package_manifest_bounded(&manifest_path).ok()?;
    let raw = String::from_utf8(raw_bytes).ok()?;
    let is_default_manifest =
        manifest_path.file_name().and_then(|s| s.to_str()) == Some("Package.swift");
    if let Some(val) = try_parse_declarative_package_swift_inner(&raw, pkg_dir, true) {
        return Some(parse_declarative_json_to_graph_for_platform_and_config(
            &val,
            pkg_dir,
            opts.platform,
            opts.is_debug,
        ));
    }
    if opts.allow_untrusted_plugins
        && let Some(val) =
            super::super::dump_package::try_dump_package_authoritative_cached_with_dev_dir(
                pkg_dir,
                swift_version,
                opts.cache_dir,
                opts.developer_dir,
                opts.allow_untrusted_plugins,
            )
    {
        return Some(parse_declarative_json_to_graph_for_platform_and_config(
            &val,
            pkg_dir,
            opts.platform,
            opts.is_debug,
        ));
    }
    let mut graph = parse_manifest_graph_structural_for_platform_and_config(
        &raw,
        pkg_dir,
        opts.platform,
        opts.is_debug,
    );
    // If a versioned manifest omitted products/targets that live in Package.swift, merge fallback.
    if graph.targets.is_empty()
        && !is_default_manifest
        && let Ok(base_bytes) = super::super::dump_package::read_package_manifest_bounded(
            &pkg_dir.join("Package.swift"),
        )
        && let Ok(base_raw) = String::from_utf8(base_bytes)
    {
        graph = parse_manifest_graph_structural_for_platform_and_config(
            &base_raw,
            pkg_dir,
            opts.platform,
            opts.is_debug,
        );
    }
    Some(graph)
}

#[cfg(test)]
pub(in crate::spm_graph) fn load_manifest_graph_for_swift_version(
    pkg_dir: &Path,
    swift_version: &str,
    allow_untrusted_plugins: bool,
) -> Option<ParsedManifestGraph> {
    load_manifest_graph_for_swift_version_with_cache(
        pkg_dir,
        swift_version,
        allow_untrusted_plugins,
        None,
        None,
    )
}

pub(super) fn load_manifest_graph_with_options(
    pkg_dir: &Path,
    opts: LoadManifestGraphOptions<'_>,
) -> Option<ParsedManifestGraph> {
    let sv = opts
        .swift_version_hint
        .map(str::trim)
        .filter(|s| parse_swift_version_tuple(s).is_some())
        .unwrap_or_else(|| detect_host_swift_version_for_preflight());
    load_manifest_graph_for_swift_version_with_opts(pkg_dir, sv, opts)
}
