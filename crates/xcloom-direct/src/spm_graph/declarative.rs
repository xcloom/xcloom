use super::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Fast pure-Rust parser for declarative `Package.swift` manifests (including host `#if` blocks,
/// simple top-level `let`/`var` constant bindings, simple `\(ident)` string interpolation,
/// array `+`/`+=`, inert `ProcessInfo` env checks, `swiftSettings`/`cSettings`/`cxxSettings`/
/// `linkerSettings`, `.when(...)` conditions, `cLanguageStandard`/`cxxLanguageStandard`,
/// `.binaryTarget`, and `.systemLibrary`).
///
/// Returns `None` immediately on any versioned `Package@swift-*.swift` manifest, imperative
/// control flow (`for`/`while`/`func`/`switch`, `package.targets.append`, `.plugin`/`.macro`, or
/// active `ProcessInfo` env overrides), or any unresolvable expression so the caller falls back
/// cleanly to real `swift package dump-package` with zero semantic drift.
pub fn try_parse_declarative_package_swift(raw: &str, pkg_dir: &Path) -> Option<Value> {
    try_parse_declarative_package_swift_inner(raw, pkg_dir, false)
}

pub(super) fn try_parse_declarative_package_swift_inner(
    raw: &str,
    pkg_dir: &Path,
    allow_versioned_preselected: bool,
) -> Option<Value> {
    // Versioned manifests (`Package@swift-6.swift`, `Package@swift-6.2.swift`, etc.) take
    // precedence under SwiftPM; unless the caller already selected the active manifest file,
    // delegate directly to `swift package dump-package`.
    if !allow_versioned_preselected && let Ok(rd) = fs::read_dir(pkg_dir) {
        for ent in rd.flatten() {
            if let Some(fname) = ent.file_name().to_str()
                && fname.starts_with("Package@swift-")
                && fname.ends_with(".swift")
            {
                return None;
            }
        }
    }

    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let stripped = strip_swift_comments(raw);
    let cleaned = preprocess_host_swift_conditionals(&stripped)?;

    // Reject constructs requiring real Swift evaluation (scanning outside string literals so
    // package names/paths containing words like "for" do not cause false fallbacks).
    if contains_forbidden_swift_construct(&cleaned) {
        return None;
    }

    let pkg_decl_pos = find_let_package_decl(&cleaned)?;
    let preamble = &cleaned[..pkg_decl_pos];
    let vars = parse_declarative_preamble(preamble)?;

    let pkg_tail = &cleaned[pkg_decl_pos..];
    let pkg_idx = pkg_tail.find("Package(")?;
    let pkg_body = extract_balanced_parens(&pkg_tail[pkg_idx + "Package(".len()..])?;
    // Reject trailing imperative mutations after `let package = Package(...)`
    let after_pkg = pkg_tail[pkg_idx + "Package(".len() + pkg_body.len() + 1..].trim();
    if !after_pkg.is_empty() {
        return None;
    }

    // Reject control flow / closures / ternary expressions inside `Package(...)` body.
    if contains_imperative_body_construct(pkg_body) {
        return None;
    }

    let name = resolve_named_string_arg(pkg_body, "name", &vars)?;
    let default_loc = resolve_optional_named_string_arg(pkg_body, "defaultLocalization", &vars)?;
    let c_std = match find_top_level_named_arg(pkg_body, "cLanguageStandard") {
        Some(raw_std) => {
            let trimmed = raw_std.trim();
            if trimmed == "nil" {
                None
            } else {
                let resolved = resolve_single_expr(trimmed, &vars)?;
                Some(map_c_language_standard(&resolved)?.to_string())
            }
        }
        None => None,
    };
    let cxx_std = match find_top_level_named_arg(pkg_body, "cxxLanguageStandard") {
        Some(raw_std) => {
            let trimmed = raw_std.trim();
            if trimmed == "nil" {
                None
            } else {
                let resolved = resolve_single_expr(trimmed, &vars)?;
                Some(map_cxx_language_standard(&resolved)?.to_string())
            }
        }
        None => None,
    };

    // Reject package-level `traits:` definitions (handled by dump-package) while allowing
    // `.package(..., traits: [...])` inside `dependencies:`.
    if find_top_level_named_arg(pkg_body, "traits").is_some() {
        return None;
    }

    let mut platforms: Vec<Value> = Vec::new();
    if let Some(plats_raw) = find_top_level_named_arg(pkg_body, "platforms") {
        let plats_arr = resolve_expr_to_array_inner(plats_raw, &vars)?;
        for (pkind, pbody) in parse_dot_calls_strict(&plats_arr, &vars)? {
            let plat_name = map_swiftpm_platform_token(&pkind)?;
            let ver = parse_swiftpm_platform_version(pbody.trim(), &vars)?;
            platforms.push(serde_json::json!({
                "platformName": plat_name,
                "version": ver,
            }));
        }
    }

    let mut swift_modes: Vec<Value> = Vec::new();
    if let Some(modes_raw) = find_top_level_named_arg(pkg_body, "swiftLanguageModes")
        .or_else(|| find_top_level_named_arg(pkg_body, "swiftLanguageVersions"))
    {
        let resolved = resolve_expr_to_array_inner(modes_raw, &vars)?;
        for tok in split_top_level_commas(&resolved) {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let expanded = resolve_single_expr(t, &vars)?;
            let ver = parse_swift_language_mode_token(&expanded, &vars)?;
            swift_modes.push(Value::String(ver));
        }
    } else if let Some(tv) = extract_swift_tools_version(raw)
        && (tv.starts_with("6.") || tv == "6")
    {
        swift_modes.push(Value::String("6".into()));
    }

    let mut products: Vec<Value> = Vec::new();
    if let Some(prods_raw) = find_top_level_named_arg(pkg_body, "products") {
        let prods_arr = resolve_expr_to_array_inner(prods_raw, &vars)?;
        for (kind, body) in parse_dot_calls_strict(&prods_arr, &vars)? {
            if kind == "library" {
                let pname = resolve_named_string_arg(&body, "name", &vars)?;
                let targets_raw = find_top_level_named_arg(&body, "targets")?;
                let targets_arr = resolve_expr_to_array_inner(targets_raw, &vars)?;
                let targets: Vec<Value> = extract_string_literals_strict(&targets_arr, &vars)?
                    .into_iter()
                    .map(Value::String)
                    .collect();
                let lib_type = match find_top_level_named_arg(&body, "type") {
                    Some(raw_type) => {
                        let resolved = resolve_single_expr(raw_type.trim(), &vars)?;
                        let rt = resolved.trim();
                        if rt == "nil" || rt == ".automatic" {
                            "automatic"
                        } else if rt == ".dynamic" || rt.ends_with(".dynamic") {
                            "dynamic"
                        } else if rt == ".static" || rt.ends_with(".static") {
                            "static"
                        } else {
                            return None;
                        }
                    }
                    None => "automatic",
                };
                products.push(serde_json::json!({
                    "name": pname,
                    "targets": targets,
                    "type": { "library": [lib_type] },
                }));
            } else if kind == "executable" {
                let pname = resolve_named_string_arg(&body, "name", &vars)?;
                let targets_raw = find_top_level_named_arg(&body, "targets")?;
                let targets_arr = resolve_expr_to_array_inner(targets_raw, &vars)?;
                let targets: Vec<Value> = extract_string_literals_strict(&targets_arr, &vars)?
                    .into_iter()
                    .map(Value::String)
                    .collect();
                products.push(serde_json::json!({
                    "name": pname,
                    "targets": targets,
                    "type": { "executable": null },
                }));
            } else {
                return None;
            }
        }
    }

    let mut dependencies: Vec<Value> = Vec::new();
    if let Some(deps_raw) = find_top_level_named_arg(pkg_body, "dependencies") {
        let deps_arr = resolve_expr_to_array_inner(deps_raw, &vars)?;
        for (kind, body) in parse_dot_calls_strict(&deps_arr, &vars)? {
            if kind != "package" {
                return None;
            }
            if find_top_level_named_arg(&body, "id").is_some() {
                // Registry package dependency -> delegate to dump-package.
                return None;
            }
            let explicit_name = resolve_optional_named_string_arg(&body, "name", &vars)?;
            if let Some(path_str) = resolve_optional_named_string_arg(&body, "path", &vars)? {
                let abs = pkg_dir.join(&path_str);
                let canon = fs::canonicalize(&abs).unwrap_or_else(|_| lexically_clean_path(&abs));
                // SwiftPM always derives local package identity from the resolved directory
                // basename (NOT from `..` or the deprecated `name:` label).
                let id_basis = canon
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                    .unwrap_or(&path_str);
                let id = normalize_spm_identity(id_basis);
                let mut entry = serde_json::Map::new();
                entry.insert("identity".into(), Value::String(id));
                entry.insert("path".into(), Value::String(canon.display().to_string()));
                if let Some(n) = explicit_name {
                    entry.insert(
                        "nameForTargetDependencyResolutionOnly".into(),
                        Value::String(n),
                    );
                }
                dependencies.push(serde_json::json!({
                    "fileSystem": [Value::Object(entry)]
                }));
            } else {
                let url_str = resolve_named_string_arg(&body, "url", &vars)?;
                // SwiftPM derives sourceControl identity from the repository URL (deprecated
                // `name:` is recorded only as `nameForTargetDependencyResolutionOnly`).
                let id = normalize_spm_identity(&url_str);
                let mut entry = serde_json::Map::new();
                entry.insert("identity".into(), Value::String(id));
                entry.insert(
                    "location".into(),
                    serde_json::json!({ "remote": [{ "urlString": url_str }] }),
                );
                if let Some(n) = explicit_name {
                    entry.insert(
                        "nameForTargetDependencyResolutionOnly".into(),
                        Value::String(n),
                    );
                }
                dependencies.push(serde_json::json!({
                    "sourceControl": [Value::Object(entry)]
                }));
            }
        }
    }

    let pkg_tools_allows_package_access = extract_swift_tools_version(raw)
        .map(|tv| {
            let mut parts = tv.split('.');
            let maj = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(5);
            let min = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            (maj, min) >= (5, 9)
        })
        .unwrap_or(true);
    let mut targets: Vec<Value> = Vec::new();
    if let Some(tgts_raw) = find_top_level_named_arg(pkg_body, "targets") {
        let tgts_arr = resolve_expr_to_array_inner(tgts_raw, &vars)?;
        for (kind, body) in parse_dot_calls_strict(&tgts_arr, &vars)? {
            let ttype = match kind.as_str() {
                "target" => "regular",
                "executableTarget" => "executable",
                "testTarget" => "test",
                "binaryTarget" => "binary",
                "systemLibrary" => "system",
                "macro" => "macro",
                _ => return None,
            };
            if find_top_level_named_arg(&body, "plugins").is_some() {
                return None;
            }
            let tname = resolve_named_string_arg(&body, "name", &vars)?;
            let path_opt = resolve_optional_named_string_arg(&body, "path", &vars)?;
            let url_opt = resolve_optional_named_string_arg(&body, "url", &vars)?;
            let pub_hdr_opt = resolve_optional_named_string_arg(&body, "publicHeadersPath", &vars)?;
            let excludes: Vec<Value> = match find_top_level_named_arg(&body, "exclude") {
                Some(raw_ex) => {
                    let resolved = resolve_expr_to_array_inner(raw_ex, &vars)?;
                    extract_string_literals_strict(&resolved, &vars)?
                        .into_iter()
                        .map(Value::String)
                        .collect()
                }
                None => Vec::new(),
            };
            let sources: Option<Vec<Value>> = match find_top_level_named_arg(&body, "sources") {
                Some(raw_srcs) => {
                    if raw_srcs.trim() == "nil" {
                        None
                    } else {
                        let resolved = resolve_expr_to_array_inner(raw_srcs, &vars)?;
                        Some(
                            extract_string_literals_strict(&resolved, &vars)?
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        )
                    }
                }
                None => None,
            };

            let mut tdeps: Vec<Value> = Vec::new();
            if let Some(da_raw) = find_top_level_named_arg(&body, "dependencies") {
                let da = resolve_expr_to_array_inner(da_raw, &vars)?;
                for item in split_top_level_commas(&da) {
                    let raw_it = item.trim();
                    if raw_it.is_empty() {
                        continue;
                    }
                    let expanded = resolve_single_expr(raw_it, &vars)?;
                    let it = expanded.trim();
                    if it.starts_with('"') {
                        let s = resolve_string_expr(it, &vars)?;
                        tdeps.push(serde_json::json!({ "byName": [s, null] }));
                    } else if let Some(rest) = it.strip_prefix(".target(") {
                        let b = extract_balanced_parens(rest)?;
                        if !rest[b.len() + 1..].trim().is_empty() {
                            return None;
                        }
                        let dn = resolve_named_string_arg(b, "name", &vars)?;
                        let cond = parse_optional_condition_arg(b, &vars)?;
                        tdeps.push(serde_json::json!({ "target": [dn, cond] }));
                    } else if let Some(rest) = it.strip_prefix(".byName(") {
                        let b = extract_balanced_parens(rest)?;
                        if !rest[b.len() + 1..].trim().is_empty() {
                            return None;
                        }
                        let dn = resolve_named_string_arg(b, "name", &vars)?;
                        let cond = parse_optional_condition_arg(b, &vars)?;
                        tdeps.push(serde_json::json!({ "byName": [dn, cond] }));
                    } else {
                        let rest = it.strip_prefix(".product(")?;
                        let b = extract_balanced_parens(rest)?;
                        if !rest[b.len() + 1..].trim().is_empty() {
                            return None;
                        }
                        if find_top_level_named_arg(b, "moduleAliases").is_some() {
                            return None;
                        }
                        let pn = resolve_named_string_arg(b, "name", &vars)?;
                        let pk = resolve_named_string_arg(b, "package", &vars)?;
                        let cond = parse_optional_condition_arg(b, &vars)?;
                        tdeps.push(serde_json::json!({ "product": [pn, pk, null, cond] }));
                    }
                }
            }

            let mut resources: Vec<Value> = Vec::new();
            if let Some(ra_raw) = find_top_level_named_arg(&body, "resources") {
                let ra = resolve_expr_to_array_inner(ra_raw, &vars)?;
                for (rkind, rbody) in parse_dot_calls_strict(&ra, &vars)? {
                    let raw_rpath = extract_first_string_arg(&rbody, &vars)?;
                    let rpath = normalize_spm_resource_path(&raw_rpath);
                    if rkind == "process" {
                        let mut proc_obj = serde_json::Map::new();
                        if let Some(loc_raw) = find_top_level_named_arg(&rbody, "localization") {
                            let loc_resolved = resolve_single_expr(loc_raw.trim(), &vars)?;
                            let loc_t = loc_resolved.trim();
                            if loc_t != "nil" {
                                let loc_val = match loc_t.trim_start_matches('.') {
                                    "default" => "default",
                                    "base" => "base",
                                    _ => return None,
                                };
                                proc_obj
                                    .insert("localization".into(), Value::String(loc_val.into()));
                            }
                        }
                        resources.push(serde_json::json!({
                            "path": rpath,
                            "rule": { "process": Value::Object(proc_obj) }
                        }));
                    } else if rkind == "copy" {
                        resources
                            .push(serde_json::json!({ "path": rpath, "rule": { "copy": {} } }));
                    } else {
                        return None;
                    }
                }
            }

            // Emit settings in SwiftPM's canonical tool order: c, cxx, swift, linker.
            let mut settings: Vec<Value> = Vec::new();
            for (arg_name, tool_name) in [
                ("cSettings", "c"),
                ("cxxSettings", "cxx"),
                ("swiftSettings", "swift"),
                ("linkerSettings", "linker"),
            ] {
                if let Some(sa_raw) = find_top_level_named_arg(&body, arg_name) {
                    if sa_raw.trim() == "nil" {
                        continue;
                    }
                    let sa = resolve_expr_to_array_inner(sa_raw, &vars)?;
                    parse_declarative_settings_array(&sa, tool_name, &vars, &mut settings)?;
                }
            }

            // SwiftPM sets `packageAccess = false` on binary and system library targets.
            let target_package_access =
                pkg_tools_allows_package_access && !matches!(ttype, "binary" | "system");

            let mut tobj = serde_json::Map::new();
            tobj.insert("name".into(), Value::String(tname));
            tobj.insert("type".into(), Value::String(ttype.into()));
            tobj.insert("dependencies".into(), Value::Array(tdeps));
            tobj.insert("exclude".into(), Value::Array(excludes));
            tobj.insert("resources".into(), Value::Array(resources));
            tobj.insert("settings".into(), Value::Array(settings));
            tobj.insert("packageAccess".into(), Value::Bool(target_package_access));
            if let Some(p) = path_opt {
                tobj.insert("path".into(), Value::String(p));
            }
            if let Some(u) = url_opt {
                tobj.insert("url".into(), Value::String(u));
            }
            if let Some(ph) = pub_hdr_opt {
                tobj.insert("publicHeadersPath".into(), Value::String(ph));
            }
            if let Some(srcs) = sources {
                tobj.insert("sources".into(), Value::Array(srcs));
            }
            targets.push(Value::Object(tobj));
        }
    }

    let mut root = serde_json::Map::new();
    root.insert("name".into(), Value::String(name));
    if let Some(dl) = default_loc {
        root.insert("defaultLocalization".into(), Value::String(dl));
    }
    if !platforms.is_empty() {
        root.insert("platforms".into(), Value::Array(platforms));
    }
    if !swift_modes.is_empty() {
        root.insert("swiftLanguageVersions".into(), Value::Array(swift_modes));
    }
    if let Some(cs) = c_std {
        root.insert("cLanguageStandard".into(), Value::String(cs));
    }
    if let Some(cxxs) = cxx_std {
        root.insert("cxxLanguageStandard".into(), Value::String(cxxs));
    }
    root.insert("products".into(), Value::Array(products));
    root.insert("dependencies".into(), Value::Array(dependencies));
    root.insert("targets".into(), Value::Array(targets));
    Some(Value::Object(root))
}

fn lexically_clean_path(path: &Path) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if !matches!(stack.last(), Some(Component::RootDir)) {
                    stack.push(c);
                }
            }
            other => stack.push(other),
        }
    }
    let mut out = PathBuf::new();
    for c in stack {
        out.push(c.as_os_str());
    }
    out
}

fn normalize_spm_resource_path(raw: &str) -> String {
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

fn map_c_language_standard(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    let tok = t
        .strip_prefix("CLanguageStandard.")
        .or_else(|| t.strip_prefix('.'))?;
    match tok.trim() {
        "c89" => Some("c89"),
        "c90" => Some("c90"),
        "iso9899_1990" => Some("iso9899:1990"),
        "iso9899_199409" => Some("iso9899:199409"),
        "gnu89" => Some("gnu89"),
        "gnu90" => Some("gnu90"),
        "c99" => Some("c99"),
        "iso9899_1999" => Some("iso9899:1999"),
        "gnu99" => Some("gnu99"),
        "c11" => Some("c11"),
        "iso9899_2011" => Some("iso9899:2011"),
        "gnu11" => Some("gnu11"),
        "c17" => Some("c17"),
        "c18" => Some("c18"),
        "iso9899_2017" => Some("iso9899:2017"),
        "iso9899_2018" => Some("iso9899:2018"),
        "gnu17" => Some("gnu17"),
        "gnu18" => Some("gnu18"),
        "c2x" => Some("c2x"),
        "gnu2x" => Some("gnu2x"),
        _ => None,
    }
}

fn map_cxx_language_standard(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    let tok = t
        .strip_prefix("CXXLanguageStandard.")
        .or_else(|| t.strip_prefix('.'))?;
    match tok.trim() {
        "cxx98" => Some("c++98"),
        "cxx03" => Some("c++03"),
        "cxx11" => Some("c++11"),
        "cxx14" => Some("c++14"),
        "cxx17" => Some("c++17"),
        "cxx1z" => Some("c++1z"),
        "cxx20" => Some("c++20"),
        "cxx2b" => Some("c++2b"),
        "gnucxx98" => Some("gnu++98"),
        "gnucxx03" => Some("gnu++03"),
        "gnucxx11" => Some("gnu++11"),
        "gnucxx14" => Some("gnu++14"),
        "gnucxx17" => Some("gnu++17"),
        "gnucxx1z" => Some("gnu++1z"),
        "gnucxx20" => Some("gnu++20"),
        "gnucxx2b" => Some("gnu++2b"),
        _ => None,
    }
}

fn parse_swift_language_mode_token(raw: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let t = raw.trim();
    let stripped = t
        .strip_prefix("SwiftLanguageMode.")
        .or_else(|| t.strip_prefix("SwiftVersion."))
        .or_else(|| t.strip_prefix('.'))?;
    match stripped.trim() {
        "v6" => Some("6".into()),
        "v5" => Some("5".into()),
        "v4_2" => Some("4.2".into()),
        "v4" => Some("4".into()),
        "v3" => Some("3".into()),
        other => {
            if let Some(rest) = other.strip_prefix("version(") {
                let inner = extract_balanced_parens(rest)?;
                if !rest[inner.len() + 1..].trim().is_empty() {
                    return None;
                }
                resolve_string_expr(inner, vars)
            } else {
                None
            }
        }
    }
}

/// Mask out string literal contents so keyword/construct scanners only inspect Swift code tokens.
/// Returns `None` if multiline (`"""`) or raw (`#"`) strings are encountered (forcing dump-package).
fn mask_swift_strings_for_scan(src: &str) -> Option<String> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 1 < bytes.len() && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#')
        {
            return None;
        }
        if bytes[i] == b'"' {
            if src[i..].starts_with("\"\"\"") {
                return None;
            }
            out.push('"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out.push(' ');
                    i += 1;
                    if let Some(ch) = src[i..].chars().next() {
                        if ch == '\n' {
                            out.push('\n');
                        } else {
                            for _ in 0..ch.len_utf8() {
                                out.push(' ');
                            }
                        }
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                    break;
                }
                let ch = src[i..].chars().next()?;
                if ch == '\n' {
                    out.push('\n');
                } else {
                    for _ in 0..ch.len_utf8() {
                        out.push(' ');
                    }
                }
                i += ch.len_utf8();
            }
            continue;
        }
        let ch = src[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

fn contains_swift_keyword(masked: &str, kw: &str) -> bool {
    let bytes = masked.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = masked[start..].find(kw) {
        let idx = start + rel;
        let end = idx + kw.len();
        let before_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric()
                || bytes[idx - 1] == b'_'
                || bytes[idx - 1] == b'.');
        let after_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

fn contains_forbidden_swift_construct(cleaned: &str) -> bool {
    let Some(masked) = mask_swift_strings_for_scan(cleaned) else {
        return true;
    };
    for tok in [
        "#if",
        "#elseif",
        "#else",
        "#endif",
        "FileManager",
        "Context.environment",
        "plugins:",
        ".plugin(",
        "package.",
        ".map",
        ".compactMap",
        ".flatMap",
        ".filter",
        ".reduce",
    ] {
        if masked.contains(tok) {
            return true;
        }
    }
    for kw in [
        "for",
        "while",
        "func",
        "switch",
        "struct",
        "class",
        "enum",
        "extension",
        "guard",
        "return",
    ] {
        if contains_swift_keyword(&masked, kw) {
            return true;
        }
    }
    false
}

fn contains_imperative_body_construct(pkg_body: &str) -> bool {
    let Some(masked) = mask_swift_strings_for_scan(pkg_body) else {
        return true;
    };
    contains_swift_keyword(&masked, "if") || masked.contains('?') || masked.contains('{')
}

fn find_let_package_decl(cleaned: &str) -> Option<usize> {
    let masked = mask_swift_strings_for_scan(cleaned)?;
    let bytes = masked.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = masked[start..].find("let") {
        let idx = start + rel;
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if before_ok {
            let after_let = idx + 3;
            if after_let < bytes.len() && bytes[after_let].is_ascii_whitespace() {
                let rest = masked[after_let..].trim_start();
                if let Some(after_pkg) = rest.strip_prefix("package") {
                    let next_ok = after_pkg
                        .as_bytes()
                        .first()
                        .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
                    if next_ok {
                        return Some(idx);
                    }
                }
            }
        }
        start = idx + 3;
    }
    None
}

fn extract_swift_tools_version(raw: &str) -> Option<String> {
    let first = raw.strip_prefix('\u{FEFF}').unwrap_or(raw).lines().next()?;
    let idx = first.find("swift-tools-version:")?;
    let rest = first[idx + "swift-tools-version:".len()..].trim();
    let ver: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if ver.is_empty() {
        None
    } else {
        Some(ver)
    }
}

fn eval_host_swift_if_cond(cond: &str) -> Option<bool> {
    let t = cond.trim();
    if let Some(inner) = t.strip_prefix('!') {
        return eval_host_swift_if_cond(inner).map(|b| !b);
    }
    let is_macos_host = cfg!(target_os = "macos");
    match t {
        "os(macOS)" | "canImport(Darwin)" | "canImport(Compression)" => Some(is_macos_host),
        "os(Linux)" => Some(cfg!(target_os = "linux")),
        "os(Windows)" | "os(Android)" | "os(WASI)" | "os(FreeBSD)" | "os(OpenBSD)" | "os(iOS)"
        | "os(tvOS)" | "os(watchOS)" | "os(visionOS)" => Some(false),
        _ => None,
    }
}

fn preprocess_host_swift_conditionals(src: &str) -> Option<String> {
    let mut out = String::with_capacity(src.len());
    // Stack of (parent_active, branch_matched, current_active)
    let mut stack: Vec<(bool, bool, bool)> = Vec::new();
    for line in src.lines() {
        let t = line.trim();
        if let Some(cond) = t.strip_prefix("#if ") {
            let parent_active = stack.last().map(|s| s.2).unwrap_or(true);
            let val = eval_host_swift_if_cond(cond)?;
            let cur = parent_active && val;
            stack.push((parent_active, val, cur));
            continue;
        }
        if let Some(cond) = t.strip_prefix("#elseif ") {
            let top = stack.last_mut()?;
            let val = eval_host_swift_if_cond(cond)?;
            if top.1 {
                top.2 = false;
            } else {
                top.1 = val;
                top.2 = top.0 && val;
            }
            continue;
        }
        if t == "#else" {
            let top = stack.last_mut()?;
            top.2 = top.0 && !top.1;
            top.1 = true;
            continue;
        }
        if t == "#endif" {
            stack.pop()?;
            continue;
        }
        if stack.last().map(|s| s.2).unwrap_or(true) {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !stack.is_empty() {
        return None;
    }
    Some(out)
}

fn is_swift_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_declarative_preamble(preamble: &str) -> Option<BTreeMap<String, String>> {
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let bytes = preamble.as_bytes();
    let mut i = 0usize;
    let n = bytes.len();

    let skip_ws = |idx: &mut usize| {
        while *idx < n && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
    };

    while i < n {
        skip_ws(&mut i);
        if i >= n {
            break;
        }
        let rem = &preamble[i..];
        if rem.starts_with("import ") {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip inert `if ProcessInfo.processInfo.environment["VAR"] == "..." { ... }` blocks when
        // the referenced env var is unset; fall back to dump-package if set.
        if rem.starts_with("if ") {
            let brace_rel = rem.find('{')?;
            let cond = rem["if ".len()..brace_rel].trim();
            if !cond.contains("ProcessInfo.processInfo.environment[") {
                return None;
            }
            let eq_idx = cond.find("environment[")? + "environment[".len();
            let env_key_raw = extract_balanced(&cond[eq_idx..], b'[', b']')?;
            let env_key = unquote_swift_string(env_key_raw)?;
            if std::env::var_os(&env_key).is_some() {
                return None;
            }
            let body_start = i + brace_rel + 1;
            let block = extract_balanced(&preamble[body_start..], b'{', b'}')?;
            i = body_start + block.len() + 1;
            continue;
        }

        // Top-level `let <ident>[: Type] = <expr>` or `var <ident>[: Type] = <expr>`
        if rem.starts_with("let ") || rem.starts_with("var ") {
            i += 4;
            skip_ws(&mut i);
            let name_start = i;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let vname = &preamble[name_start..i];
            if !is_swift_ident(vname) {
                return None;
            }
            // Scan to top-level `=` (skipping optional `: [Type]` annotation)
            let mut b = 0usize;
            let mut p = 0usize;
            let mut eq_pos = None;
            while i < n {
                match bytes[i] {
                    b'[' => b += 1,
                    b']' => b = b.saturating_sub(1),
                    b'(' => p += 1,
                    b')' => p = p.saturating_sub(1),
                    b'=' if b == 0 && p == 0 => {
                        eq_pos = Some(i);
                        i += 1;
                        break;
                    }
                    b'\n' if b == 0 && p == 0 => break,
                    _ => {}
                }
                i += 1;
            }
            eq_pos?;
            skip_ws(&mut i);
            let expr_start = i;
            let expr_end = scan_balanced_stmt_end(preamble, i);
            let expr = preamble[expr_start..expr_end].trim();
            i = expr_end;
            let resolved = eval_preamble_expr(expr, &vars)?;
            vars.insert(vname.to_string(), resolved);
            continue;
        }

        // Support `<var> += [...]` (e.g. swift-atomics `_swiftSettings += [...]`)
        let ident_start = i;
        while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let ident = &preamble[ident_start..i];
        skip_ws(&mut i);
        if is_swift_ident(ident) && preamble[i..].starts_with("+=") {
            i += 2;
            skip_ws(&mut i);
            let expr_start = i;
            let expr_end = scan_balanced_stmt_end(preamble, i);
            let rhs_raw = preamble[expr_start..expr_end].trim();
            i = expr_end;
            let prev = vars.get(ident)?.clone();
            let rhs = eval_preamble_expr(rhs_raw, &vars)?;
            let combined = concat_array_exprs(&prev, &rhs)?;
            vars.insert(ident.to_string(), combined);
            continue;
        }

        return None;
    }

    Some(vars)
}

fn scan_balanced_stmt_end(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = start;
    let mut p = 0usize;
    let mut b = 0usize;
    let mut c = 0usize;
    let mut in_str = false;
    while i < n {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => p += 1,
            b')' => p = p.saturating_sub(1),
            b'[' => b += 1,
            b']' => b = b.saturating_sub(1),
            b'{' => c += 1,
            b'}' => c = c.saturating_sub(1),
            b'\n' if p == 0 && b == 0 && c == 0 => {
                // Continue across line break only if next non-ws token starts with `+` or `?` or `:`
                let mut j = i + 1;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && matches!(bytes[j], b'+' | b'?' | b':') {
                    i = j;
                    continue;
                }
                return i;
            }
            _ => {}
        }
        i += 1;
    }
    n
}

fn eval_preamble_expr(expr: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let t = expr.trim();
    if t.contains("ProcessInfo.processInfo.environment[") {
        // Handle `ProcessInfo.processInfo.environment["VAR"] == "1" ? .dynamic : nil`
        let eq_idx = t.find("environment[")? + "environment[".len();
        let env_key_raw = extract_balanced(&t[eq_idx..], b'[', b']')?;
        let env_key = unquote_swift_string(env_key_raw)?;
        if std::env::var_os(&env_key).is_some() {
            return None;
        }
        let colon = t.rfind(':')?;
        return Some(t[colon + 1..].trim().to_string());
    }
    if let Some((lhs, rhs)) = split_top_level_plus(t) {
        let l = eval_preamble_expr(lhs, vars)?;
        let r = eval_preamble_expr(rhs, vars)?;
        if l.trim().starts_with('[') && r.trim().starts_with('[') {
            return concat_array_exprs(&l, &r);
        }
        let ls = resolve_string_expr(&l, vars)?;
        let rs = resolve_string_expr(&r, vars)?;
        return Some(quote_swift_string(&format!("{ls}{rs}")));
    }
    if t.starts_with("if ") || t.contains("Context.environment") || t.contains('{') {
        return None;
    }
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let resolved = resolve_string_expr(t, vars)?;
        return Some(quote_swift_string(&resolved));
    }
    if is_swift_ident(t) && t != "nil" && t != "true" && t != "false" {
        return vars.get(t).cloned();
    }
    Some(t.to_string())
}

fn quote_swift_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn split_top_level_plus(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut p = 0usize;
    let mut b = 0usize;
    let mut c = 0usize;
    let mut in_str = false;
    let mut i = 0usize;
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
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => p += 1,
            b')' => p = p.saturating_sub(1),
            b'[' => b += 1,
            b']' => b = b.saturating_sub(1),
            b'{' => c += 1,
            b'}' => c = c.saturating_sub(1),
            b'+' if p == 0 && b == 0 && c == 0 => {
                return Some((s[..i].trim(), s[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn concat_array_exprs(lhs: &str, rhs: &str) -> Option<String> {
    let li = extract_balanced(lhs.trim().strip_prefix('[')?, b'[', b']')?.trim();
    let ri = extract_balanced(rhs.trim().strip_prefix('[')?, b'[', b']')?.trim();
    let combined = match (li.is_empty(), ri.is_empty()) {
        (true, true) => String::new(),
        (true, false) => ri.to_string(),
        (false, true) => li.to_string(),
        (false, false) => format!("{}, {}", li.trim_end_matches(','), ri),
    };
    Some(format!("[{combined}]"))
}

fn resolve_single_expr(expr: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let t = expr.trim();
    if is_swift_ident(t) && t != "nil" && t != "true" && t != "false" {
        return vars.get(t).cloned();
    }
    Some(t.to_string())
}

fn resolve_expr_to_array_inner(expr: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let resolved = eval_preamble_expr(expr, vars)?;
    let trimmed = resolved.trim();
    let rest = trimmed.strip_prefix('[')?;
    let inner = extract_balanced(rest, b'[', b']')?;
    if !rest[inner.len() + 1..].trim().is_empty() {
        return None;
    }
    Some(inner.to_string())
}

fn parse_swiftpm_platform_version(raw: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let t = raw.trim();
    if t.starts_with('"') || is_swift_ident(t) {
        // String version literals (e.g. `.iOS("15")`, `.tvOS("16.4")`) are preserved verbatim
        // by SwiftPM `dump-package`.
        let s = resolve_string_expr(t, vars)?;
        let s = s.trim();
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return None;
        }
        return Some(s.to_string());
    }
    let rest = t.strip_prefix(".v")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return None;
    }
    let dotted = rest.replace('_', ".");
    Some(if dotted.contains('.') {
        dotted
    } else {
        format!("{dotted}.0")
    })
}

fn map_swiftpm_platform_token(tok: &str) -> Option<&'static str> {
    match tok.trim().trim_start_matches('.') {
        "macOS" => Some("macos"),
        "iOS" => Some("ios"),
        "tvOS" => Some("tvos"),
        "watchOS" => Some("watchos"),
        "visionOS" => Some("visionos"),
        "macCatalyst" => Some("maccatalyst"),
        "driverKit" => Some("driverkit"),
        "linux" => Some("linux"),
        "windows" => Some("windows"),
        "android" => Some("android"),
        "wasi" => Some("wasi"),
        "openbsd" => Some("openbsd"),
        "freeBSD" => Some("freebsd"),
        _ => None,
    }
}

fn parse_when_condition_call(expr: &str, vars: &BTreeMap<String, String>) -> Option<Value> {
    let t = expr.trim();
    let rest = t.strip_prefix(".when(")?;
    let body = extract_balanced_parens(rest)?;
    if !rest[body.len() + 1..].trim().is_empty() {
        return None;
    }
    let mut obj = serde_json::Map::new();
    if let Some(pr) = find_top_level_named_arg(body, "platforms") {
        let inner = resolve_expr_to_array_inner(pr, vars)?;
        let mut names = Vec::new();
        for tok in split_top_level_commas(&inner) {
            let tt = tok.trim();
            if tt.is_empty() {
                continue;
            }
            names.push(Value::String(map_swiftpm_platform_token(tt)?.into()));
        }
        obj.insert("platformNames".into(), Value::Array(names));
    }
    if let Some(cr) = find_top_level_named_arg(body, "configuration") {
        let c = cr.trim().trim_start_matches('.');
        if c == "debug" || c == "release" {
            obj.insert("config".into(), Value::String(c.into()));
        } else {
            return None;
        }
    }
    if let Some(tr) = find_top_level_named_arg(body, "traits") {
        let inner = resolve_expr_to_array_inner(tr, vars)?;
        let traits: Vec<Value> = extract_string_literals_strict(&inner, vars)?
            .into_iter()
            .map(Value::String)
            .collect();
        obj.insert("traits".into(), Value::Array(traits));
    }
    Some(Value::Object(obj))
}

fn parse_optional_condition_arg(body: &str, vars: &BTreeMap<String, String>) -> Option<Value> {
    if let Some(c_raw) = find_top_level_named_arg(body, "condition") {
        let c_t = c_raw.trim();
        if c_t == "nil" {
            return Some(Value::Null);
        }
        let resolved = resolve_single_expr(c_t, vars)?;
        return parse_when_condition_call(&resolved, vars);
    }
    for part in split_top_level_commas(body) {
        let t = part.trim();
        if t.starts_with(".when(") {
            return parse_when_condition_call(t, vars);
        }
    }
    Some(Value::Null)
}

fn parse_declarative_settings_array(
    arr_inner: &str,
    tool: &str,
    vars: &BTreeMap<String, String>,
    out: &mut Vec<Value>,
) -> Option<()> {
    for item in split_top_level_commas(arr_inner) {
        let raw_it = item.trim();
        if raw_it.is_empty() {
            continue;
        }
        let expanded = resolve_single_expr(raw_it, vars)?;
        let t = expanded.trim();
        let rest = t.strip_prefix('.')?;
        let open = rest.find('(')?;
        let kind_name = rest[..open].trim();
        let after_open = &rest[open + 1..];
        let body = extract_balanced_parens(after_open)?;
        if !after_open[body.len() + 1..].trim().is_empty() {
            return None;
        }
        let cond = parse_optional_condition_arg(body, vars)?;
        let parts = split_top_level_commas(body);
        let first_val = parts.first().map(|s| s.trim()).unwrap_or("");

        let kind_json = match (tool, kind_name) {
            ("swift", "swiftLanguageMode") => {
                let ver = parse_swift_language_mode_token(first_val, vars)?;
                serde_json::json!({ "swiftLanguageMode": { "_0": ver } })
            }
            ("swift", "enableUpcomingFeature") => {
                let f = resolve_string_expr(first_val, vars)?;
                serde_json::json!({ "enableUpcomingFeature": { "_0": f } })
            }
            ("swift", "enableExperimentalFeature") => {
                let f = resolve_string_expr(first_val, vars)?;
                serde_json::json!({ "enableExperimentalFeature": { "_0": f } })
            }
            ("swift", "defaultIsolation") => {
                let iso = if first_val == "MainActor.self" {
                    "MainActor"
                } else if first_val == "nil" {
                    "nonisolated"
                } else {
                    return None;
                };
                serde_json::json!({ "defaultIsolation": { "_0": iso } })
            }
            ("swift", "define") => {
                let d = resolve_string_expr(first_val, vars)?;
                serde_json::json!({ "define": { "_0": d } })
            }
            ("swift", "interoperabilityMode") => {
                let mode = first_val.trim_start_matches('.');
                if !matches!(mode, "C" | "Cxx") {
                    return None;
                }
                serde_json::json!({ "interoperabilityMode": { "_0": mode } })
            }
            ("swift", "strictMemorySafety") => {
                serde_json::json!({ "strictMemorySafety": {} })
            }
            ("swift" | "c" | "cxx" | "linker", "unsafeFlags") => {
                let flags_inner = resolve_expr_to_array_inner(first_val, vars)?;
                let flags: Vec<Value> = extract_string_literals_strict(&flags_inner, vars)?
                    .into_iter()
                    .map(Value::String)
                    .collect();
                serde_json::json!({ "unsafeFlags": { "_0": flags } })
            }
            ("c" | "cxx", "define") => {
                let dname = resolve_string_expr(first_val, vars)?;
                match find_top_level_named_arg(body, "to") {
                    Some(raw_to) if raw_to.trim() != "nil" => {
                        let val = resolve_string_expr(raw_to, vars)?;
                        // SwiftPM `dump-package` encodes `.define("A", to: "B")` as `{"_0": "A=B"}`
                        // and `.define("A", to: "")` as `{"_0": "A="}`.
                        serde_json::json!({ "define": { "_0": format!("{dname}={val}") } })
                    }
                    _ => serde_json::json!({ "define": { "_0": dname } }),
                }
            }
            ("c" | "cxx", "headerSearchPath") => {
                let rel = resolve_string_expr(first_val, vars)?;
                serde_json::json!({ "headerSearchPath": { "_0": rel } })
            }
            ("linker", "linkedFramework") => {
                let fw = resolve_string_expr(first_val, vars)?;
                serde_json::json!({ "linkedFramework": { "_0": fw } })
            }
            ("linker", "linkedLibrary") => {
                let lib = resolve_string_expr(first_val, vars)?;
                serde_json::json!({ "linkedLibrary": { "_0": lib } })
            }
            _ => return None,
        };

        let mut entry = serde_json::Map::new();
        entry.insert("tool".into(), Value::String(tool.into()));
        entry.insert("kind".into(), kind_json);
        if !cond.is_null() {
            entry.insert("condition".into(), cond);
        }
        out.push(Value::Object(entry));
    }
    Some(())
}

pub(super) fn strip_swift_comments(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' {
            if s[i..].starts_with("\"\"\"") {
                out.push_str("\"\"\"");
                i += 3;
                while i < bytes.len() && !s[i..].starts_with("\"\"\"") {
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if s[i..].starts_with("\"\"\"") {
                    out.push_str("\"\"\"");
                    i += 3;
                }
                continue;
            }
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            let mut saw_newline = false;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                        saw_newline = true;
                    }
                    i += 1;
                }
            }
            if depth > 0 {
                i = bytes.len();
            }
            if !saw_newline {
                out.push(' ');
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(super) fn extract_balanced_parens(s: &str) -> Option<&str> {
    extract_balanced(s, b'(', b')')
}

pub(super) fn extract_balanced(s: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut in_str = false;
    let mut i = 0usize;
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
        } else if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(&s[..i]);
            }
        }
        i += 1;
    }
    None
}

pub(super) fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut p = 0usize;
    let mut b = 0usize;
    let mut c = 0usize;
    let mut in_str = false;
    let mut i = 0usize;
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
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => p += 1,
            b')' => p = p.saturating_sub(1),
            b'[' => b += 1,
            b']' => b = b.saturating_sub(1),
            b'{' => c += 1,
            b'}' => c = c.saturating_sub(1),
            b',' if p == 0 && b == 0 && c == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

pub(super) fn find_top_level_named_arg<'a>(body: &'a str, label: &str) -> Option<&'a str> {
    for part in split_top_level_commas(body) {
        let t = part.trim();
        if let Some(rest) = t.strip_prefix(label) {
            let r = rest.trim_start();
            if let Some(val) = r.strip_prefix(':') {
                return Some(val.trim());
            }
        }
    }
    None
}

fn unquote_swift_string_with_vars(
    raw: &str,
    vars: Option<&BTreeMap<String, String>>,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    let t = raw.trim();
    if t.starts_with("\"\"\"") || !t.starts_with('"') || !t.ends_with('"') || t.len() < 2 {
        return None;
    }
    let inner = &t[1..t.len() - 1];
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            // Unescaped quote inside string means this was not a single string literal (e.g. `"a" + "b"`).
            return None;
        }
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\'' => {
                    out.push('\'');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'0' => {
                    out.push('\0');
                    i += 1;
                }
                b'u' => {
                    i += 1;
                    if i >= bytes.len() || bytes[i] != b'{' {
                        return None;
                    }
                    i += 1;
                    let hex_start = i;
                    while i < bytes.len() && bytes[i] != b'}' {
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return None;
                    }
                    let cp = u32::from_str_radix(&inner[hex_start..i], 16).ok()?;
                    out.push(char::from_u32(cp)?);
                    i += 1;
                }
                b'(' => {
                    let var_map = vars?;
                    i += 1;
                    let expr = extract_balanced_parens(&inner[i..])?;
                    i += expr.len() + 1;
                    let val = resolve_string_expr_depth(expr, var_map, depth + 1)?;
                    out.push_str(&val);
                }
                _ => return None,
            }
            continue;
        }
        let ch = inner[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

pub(super) fn unquote_swift_string(raw: &str) -> Option<String> {
    unquote_swift_string_with_vars(raw, None, 0)
}

fn resolve_string_expr(raw: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    resolve_string_expr_depth(raw, vars, 0)
}

fn resolve_string_expr_depth(
    raw: &str,
    vars: &BTreeMap<String, String>,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    let t = raw.trim();
    if let Some((lhs, rhs)) = split_top_level_plus(t) {
        let l = resolve_string_expr_depth(lhs, vars, depth + 1)?;
        let r = resolve_string_expr_depth(rhs, vars, depth + 1)?;
        return Some(format!("{l}{r}"));
    }
    if t.starts_with('"') {
        return unquote_swift_string_with_vars(t, Some(vars), depth);
    }
    if is_swift_ident(t) && t != "nil" && t != "true" && t != "false" {
        let bound = vars.get(t)?;
        return resolve_string_expr_depth(bound, vars, depth + 1);
    }
    None
}

fn resolve_named_string_arg(
    body: &str,
    label: &str,
    vars: &BTreeMap<String, String>,
) -> Option<String> {
    let val = find_top_level_named_arg(body, label)?;
    resolve_string_expr(val, vars)
}

/// Resolve an optional named string argument:
/// - `Some(None)` if the argument is absent or explicitly `nil`,
/// - `Some(Some(s))` if present and resolved cleanly,
/// - `None` (fail closed!) if present with an unresolvable expression.
fn resolve_optional_named_string_arg(
    body: &str,
    label: &str,
    vars: &BTreeMap<String, String>,
) -> Option<Option<String>> {
    let Some(val) = find_top_level_named_arg(body, label) else {
        return Some(None);
    };
    if val.trim() == "nil" {
        return Some(None);
    }
    Some(Some(resolve_string_expr(val, vars)?))
}

fn extract_string_literals_strict(
    arr: &str,
    vars: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for part in split_top_level_commas(arr) {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        out.push(resolve_string_expr(t, vars)?);
    }
    Some(out)
}

fn extract_first_string_arg(s: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let first = split_top_level_commas(s).into_iter().next()?.trim();
    if let Some(u) = resolve_string_expr(first, vars) {
        return Some(u);
    }
    if let Some((lbl, rhs)) = first.split_once(':')
        && is_swift_ident(lbl.trim())
    {
        return resolve_string_expr(rhs.trim(), vars);
    }
    None
}

pub(super) fn extract_named_string_arg(body: &str, label: &str) -> Option<String> {
    let val = find_top_level_named_arg(body, label)?;
    unquote_swift_string(val)
}

pub(super) fn extract_string_literals(arr: &str) -> Vec<String> {
    split_top_level_commas(arr)
        .into_iter()
        .filter_map(|p| unquote_swift_string(p.trim()))
        .collect()
}

fn parse_dot_calls_strict(
    arr: &str,
    vars: &BTreeMap<String, String>,
) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    for item in split_top_level_commas(arr) {
        let raw_t = item.trim();
        if raw_t.is_empty() {
            continue;
        }
        let expanded = resolve_single_expr(raw_t, vars)?;
        let t = expanded.trim();
        let rest = t.strip_prefix('.')?;
        let open = rest.find('(')?;
        let kind = rest[..open].trim();
        if !is_swift_ident(kind) {
            return None;
        }
        let after_open = &rest[open + 1..];
        let body = extract_balanced_parens(after_open)?;
        if !after_open[body.len() + 1..].trim().is_empty() {
            return None;
        }
        out.push((kind.to_string(), body.to_string()));
    }
    Some(out)
}

/// Fast pure-Rust text scanner that extracts `.package(path: "...")` and `.package(url: "...")`
/// strings from a `Package.swift` file so ALL reachable packages can be enqueued into Wave 0
/// simultaneously (eliminating 4-5 sequential BFS `dump-package` waves on cold builds!).
pub(crate) fn prescan_package_swift_dep_refs(pdir: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut locals = Vec::new();
    let mut remote_ids = Vec::new();
    let Ok(raw) = fs::read_to_string(pdir.join("Package.swift")) else {
        return (locals, remote_ids);
    };
    let cleaned = strip_swift_comments(&raw);
    let mut idx = 0usize;
    while let Some(pos) = cleaned[idx..].find(".package(") {
        let body_start = idx + pos + ".package(".len();
        if let Some(body) = extract_balanced_parens(&cleaned[body_start..]) {
            if let Some(path_str) = extract_named_string_arg(body, "path") {
                let abs = pdir.join(&path_str);
                let canon = fs::canonicalize(&abs).unwrap_or(abs);
                if canon.join("Package.swift").is_file() {
                    locals.push(canon);
                }
            }
            if let Some(url_str) = extract_named_string_arg(body, "url") {
                remote_ids.push(normalize_spm_identity(&url_str));
            }
            if let Some(name_str) = extract_named_string_arg(body, "name") {
                remote_ids.push(normalize_spm_identity(&name_str));
            }
            idx = body_start + body.len();
        } else {
            idx = body_start;
        }
    }
    (locals, remote_ids)
}
