//! `tree-sitter-swift` CST helpers for C-1 resource hot-routing:
//!
//! 1. [`detect_swiftui_resource_init_conflicts`]: scans user Swift sources before injecting the
//!    module-level `XCLoomResourceRoutingShim.swift` (`extension SwiftUI.Image` / `extension
//!    SwiftUI.Color` `init(_:bundle:)`) so a conflicting same-module initializer skips cleanly
//!    instead of causing an ambiguous-init compiler error.
//! 2. [`extract_generated_asset_symbol_bindings`]: extracts exact byte spans and metadata for
//!    every `static let <symbol> = DeveloperToolsSupport.(ImageResource|ColorResource)(...)`
//!    binding in `actool`-generated `GeneratedAssetSymbols.swift` (including nested `enum`
//!    namespaces, backtick-escaped identifiers, and optional `thinnableName:` assets).

use super::{is_comment_kind, parse_swift_cst, strip_backticks};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tree_sitter::Node;

const MAX_RESOURCE_CST_DEPTH: usize = 2048;

/// Target type whose initializer overload would conflict with the engine resource routing shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwiftUiResourceInitTarget {
    Image,
    Color,
    StringLocalized,
}

/// One conflicting user-declared initializer discovered in a Swift source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftUiResourceInitConflict {
    pub target: SwiftUiResourceInitTarget,
    /// 1-based line number of the conflicting `init` declaration.
    pub line: usize,
    /// Compact normalized signature snippet (e.g. `extension SwiftUI.Image { init(_:bundle:) }`).
    pub signature: String,
}

/// Asset symbol kind inside `GeneratedAssetSymbols.swift`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratedAssetSymbolKind {
    ImageResource,
    ColorResource,
}

/// Exact CST span and extracted fields for one `static let` binding inside
/// `extension (DeveloperToolsSupport.)?(ImageResource|ColorResource)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedAssetSymbolBinding {
    pub kind: GeneratedAssetSymbolKind,
    /// Exact callee type written by `actool` (e.g. `DeveloperToolsSupport.ImageResource` or
    /// back-deploy unqualified `ImageResource`) preserved verbatim on re-emission.
    pub callee_type: String,
    /// Byte offset of the `property_declaration` node start (after leading attributes/comments
    /// outside the node, starting at modifiers or `let`).
    pub decl_start: usize,
    /// Byte offset of the `property_declaration` node end.
    pub decl_end: usize,
    /// Byte offset of the `let` binding keyword inside `value_binding_pattern` / `property_declaration`.
    pub let_keyword_start: usize,
    /// Exact Swift identifier text as written in source (preserving backticks like `` `default` ``).
    pub swift_identifier: String,
    /// Unescaped compiled asset catalog name from `name: "..."` or `thinnableName: "..."`.
    pub compiled_name: String,
    /// Raw string literal text (including surrounding quotes and escapes) for verbatim re-emission.
    pub compiled_name_literal: String,
    /// `true` when `actool` emitted `thinnableName:` (returns Optional `ImageResource?` / `ColorResource?`).
    pub is_thinnable: bool,
    /// `true` when the declaration already carries an explicit `nonisolated` modifier.
    pub has_nonisolated_modifier: bool,
}

/// Full CST scan result for `GeneratedAssetSymbols.swift`, including extension coverage count
/// and any unrecognized `static` members (`static let`, `static var`, `static func`) inside
/// resource extensions (`XCL-REL-052`) so unrecognized or partially recognized `actool` templates
/// never silently succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedAssetSymbolsScan {
    pub bindings: Vec<GeneratedAssetSymbolBinding>,
    pub resource_extension_count: usize,
    pub unrecognized_static_members: Vec<String>,
    /// Count of non-empty declarations inside `ImageResource`/`ColorResource` extensions that are
    /// neither recognized `static let` bindings, nested `enum` namespaces, nor `actool`'s standard
    /// `private init?(thinnableName:..., bundle:...)` helper.
    pub non_thinnable_extension_members: usize,
}

fn check_cst_depth(root: Node<'_>) -> Result<()> {
    let mut stack = vec![(root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_RESOURCE_CST_DEPTH {
            bail!("Swift CST nesting depth exceeded limit ({MAX_RESOURCE_CST_DEPTH})");
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push((child, depth + 1));
        }
    }
    Ok(())
}

/// Collect dotted user-type components (`SwiftUI.Image` -> `["SwiftUI", "Image"]`).
fn extract_user_type_segments<'a>(node: Node<'_>, source: &'a str) -> Vec<&'a str> {
    let mut out = Vec::new();
    fn walk<'a>(n: Node<'_>, src: &'a str, out: &mut Vec<&'a str>) {
        match n.kind() {
            "type_identifier" | "simple_identifier" => {
                let t = strip_backticks(&src[n.byte_range()]);
                if !t.is_empty() {
                    out.push(t);
                }
            }
            "user_type" | "identifier" => {
                let mut c = n.walk();
                for ch in n.children(&mut c) {
                    walk(ch, src, out);
                }
            }
            _ => {}
        }
    }
    walk(node, source, &mut out);
    out
}

fn is_extension_decl(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "class_declaration" {
        return false;
    }
    if let Some(kw) = node.child_by_field_name("declaration_kind") {
        return source[kw.byte_range()].trim() == "extension";
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "extension"
            || (!ch.is_named() && source[ch.byte_range()].trim() == "extension")
        {
            return true;
        }
        if ch.kind() == "class_body" {
            break;
        }
    }
    false
}

fn extension_target_segments<'a>(ext_node: Node<'_>, source: &'a str) -> Vec<&'a str> {
    if let Some(name) = ext_node.child_by_field_name("name") {
        let segs = extract_user_type_segments(name, source);
        if !segs.is_empty() {
            return segs;
        }
    }
    let mut c = ext_node.walk();
    for ch in ext_node.children(&mut c) {
        if matches!(ch.kind(), "user_type" | "type_identifier") {
            let segs = extract_user_type_segments(ch, source);
            if !segs.is_empty() {
                return segs;
            }
        }
        if ch.kind() == "class_body" {
            break;
        }
    }
    Vec::new()
}

fn classify_swiftui_extension_target(segs: &[&str]) -> Option<SwiftUiResourceInitTarget> {
    match segs {
        ["Image"] | ["SwiftUI", "Image"] => Some(SwiftUiResourceInitTarget::Image),
        ["Color"] | ["SwiftUI", "Color"] => Some(SwiftUiResourceInitTarget::Color),
        ["String"] | ["Swift", "String"] => Some(SwiftUiResourceInitTarget::StringLocalized),
        _ => None,
    }
}

fn classify_asset_resource_extension_target(segs: &[&str]) -> Option<GeneratedAssetSymbolKind> {
    match segs {
        ["ImageResource"] | ["DeveloperToolsSupport", "ImageResource"] => {
            Some(GeneratedAssetSymbolKind::ImageResource)
        }
        ["ColorResource"] | ["DeveloperToolsSupport", "ColorResource"] => {
            Some(GeneratedAssetSymbolKind::ColorResource)
        }
        _ => None,
    }
}

#[derive(Debug)]
struct ParsedInitParam<'a> {
    external_label: Option<&'a str>,
    type_text_normalized: String,
    has_default: bool,
}

fn normalize_type_tokens(node: Node<'_>, source: &str) -> String {
    let mut out = String::new();
    fn walk(n: Node<'_>, src: &str, out: &mut String) {
        if is_comment_kind(n.kind()) {
            return;
        }
        if n.child_count() == 0 {
            let tok = src[n.byte_range()].trim();
            if !tok.is_empty() {
                out.push_str(tok);
            }
            return;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            walk(ch, src, out);
        }
    }
    walk(node, source, &mut out);
    out
}

fn parse_init_parameter<'a>(param: Node<'_>, source: &'a str) -> Option<ParsedInitParam<'a>> {
    let mut first_label: Option<&'a str> = None;
    let mut seen_colon = false;
    let mut seen_eq = false;
    let mut type_parts = String::new();

    let mut c = param.walk();
    for ch in param.children(&mut c) {
        if is_comment_kind(ch.kind()) {
            continue;
        }
        let raw = source[ch.byte_range()].trim();
        if !seen_colon {
            if raw == ":" {
                seen_colon = true;
                continue;
            }
            if first_label.is_none()
                && matches!(ch.kind(), "simple_identifier" | "wildcard_pattern" | "_")
            {
                first_label = Some(strip_backticks(raw));
            }
            continue;
        }
        if !seen_eq {
            if raw == "=" {
                seen_eq = true;
                continue;
            }
            type_parts.push_str(&normalize_type_tokens(ch, source));
        }
    }

    if !seen_colon {
        return None;
    }
    Some(ParsedInitParam {
        external_label: first_label,
        type_text_normalized: type_parts,
        has_default: seen_eq,
    })
}

fn is_string_type_name(norm: &str) -> bool {
    matches!(norm, "String" | "Swift.String")
}

fn is_bundle_type_name(norm: &str) -> bool {
    matches!(
        norm,
        "Bundle"
            | "Bundle?"
            | "Bundle!"
            | "Foundation.Bundle"
            | "Foundation.Bundle?"
            | "Foundation.Bundle!"
            | "Optional<Bundle>"
            | "Optional<Foundation.Bundle>"
            | "Swift.Optional<Bundle>"
            | "Swift.Optional<Foundation.Bundle>"
    )
}

fn collect_params_from_sequence<'a>(
    parent: Node<'_>,
    source: &'a str,
    out: &mut Vec<ParsedInitParam<'a>>,
) {
    let mut c = parent.walk();
    for ch in parent.children(&mut c) {
        if is_comment_kind(ch.kind()) {
            continue;
        }
        match ch.kind() {
            "parameter" => {
                if let Some(p) = parse_init_parameter(ch, source) {
                    out.push(p);
                }
            }
            "parameter_clause" => {
                collect_params_from_sequence(ch, source, out);
            }
            "function_body" => break,
            _ => {
                // In `tree-sitter-swift`, default-value `= expr` is emitted as a sibling of
                // `parameter` directly inside `init_declaration` (before the next `,` or `)`).
                if !ch.is_named()
                    && source[ch.byte_range()].trim() == "="
                    && let Some(last) = out.last_mut()
                {
                    last.has_default = true;
                }
            }
        }
    }
}

fn collect_init_parameters<'a>(init_node: Node<'_>, source: &'a str) -> Vec<ParsedInitParam<'a>> {
    let mut out = Vec::new();
    collect_params_from_sequence(init_node, source, &mut out);
    out
}

fn is_localization_value_type_name(norm: &str) -> bool {
    matches!(
        norm,
        "String.LocalizationValue"
            | "Swift.String.LocalizationValue"
            | "LocalizationValue"
            | "Foundation.String.LocalizationValue"
    )
}

fn init_conflicts_with_string_localized_shim(params: &[ParsedInitParam<'_>]) -> Option<String> {
    let p0 = params.first()?;
    if p0.external_label != Some("localized")
        || !is_localization_value_type_name(&p0.type_text_normalized)
    {
        return None;
    }
    // Check whether the remaining parameters match our defaulted `(table:bundle:locale:comment:)`
    // prefix or are all defaulted so a `String(localized: ...)` call would become ambiguous.
    let known_labels = ["table", "bundle", "locale", "comment"];
    let mut all_known_or_default = true;
    for p in &params[1..] {
        let is_known = p.external_label.is_some_and(|l| known_labels.contains(&l));
        if !is_known && !p.has_default {
            all_known_or_default = false;
            break;
        }
    }
    all_known_or_default.then(|| "init(localized:...)".to_string())
}

fn init_conflicts_for_target(
    target: SwiftUiResourceInitTarget,
    params: &[ParsedInitParam<'_>],
) -> Option<String> {
    match target {
        SwiftUiResourceInitTarget::Image | SwiftUiResourceInitTarget::Color => {
            init_conflicts_with_resource_shim(params)
        }
        SwiftUiResourceInitTarget::StringLocalized => {
            init_conflicts_with_string_localized_shim(params)
        }
    }
}
/// True when a user `init` on `SwiftUI.Image` or `SwiftUI.Color` can conflict with our
/// module-level `internal init(_ name: Swift.String, bundle: Foundation.Bundle? = nil)`.
///
/// Matches:
/// - `init(_ name: String, bundle: Bundle? = nil)` (and non-optional `Bundle` / `Foundation.Bundle`
///   / omitted default value)
/// - `init(_ name: String)` (which becomes ambiguous at `Image("foo")` / `Color("foo")` call sites
///   when our defaulted `bundle: Bundle? = nil` overload exists)
/// - Either of the above followed only by additional parameters that carry default values (`= ...`).
fn init_conflicts_with_resource_shim(params: &[ParsedInitParam<'_>]) -> Option<String> {
    let p0 = params.first()?;
    if p0.external_label != Some("_") || !is_string_type_name(&p0.type_text_normalized) {
        return None;
    }
    if params.len() == 1 {
        return Some("init(_:)".to_string());
    }
    let p1 = &params[1];
    if p1.external_label == Some("bundle") && is_bundle_type_name(&p1.type_text_normalized) {
        if params[2..].iter().all(|p| p.has_default) {
            return Some("init(_:bundle:)".to_string());
        }
        return None;
    }
    // `init(_ name: String, extra: Int = 0)` is ALSO ambiguous at 1-arg `Image("foo")` call sites.
    if params[1..].iter().all(|p| p.has_default) {
        return Some("init(_:...)".to_string());
    }
    None
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(word) {
        let pos = start + rel;
        let left_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_';
        let right = pos + wlen;
        let right_ok =
            right == bytes.len() || !bytes[right].is_ascii_alphanumeric() && bytes[right] != b'_';
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn error_span_mentions_target_extension(text: &str) -> bool {
    let mut rest = text;
    while let Some(pos) = rest.find("extension") {
        let before_ok = pos == 0
            || (!rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_');
        let after = &rest[pos + "extension".len()..];
        let after_ok = after
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_whitespace());
        if before_ok && after_ok {
            let mut ident = after.trim_start();
            // Skip optional `@preconcurrency` / `@retroactive` style attributes before the type.
            while let Some(a) = ident.strip_prefix('@') {
                let end = a
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(a.len());
                ident = a[end..].trim_start();
            }
            let type_end = ident
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '`')
                .unwrap_or(ident.len());
            let raw_ty = &ident[..type_end];
            let segs: Vec<&str> = raw_ty.split('.').map(strip_backticks).collect();
            if classify_swiftui_extension_target(&segs).is_some() {
                return true;
            }
        }
        rest = &rest[pos + 1..];
    }
    false
}

/// Fail-closed `tree-sitter-swift` CST scan detecting any same-module user declaration on
/// `extension Image` / `extension SwiftUI.Image`, `extension Color` / `extension SwiftUI.Color`,
/// or `extension String` / `extension Swift.String` that would collide or become ambiguous with
/// `XCLoomResourceRoutingShim.swift`'s initializers.
///
/// Ignores comments, string literals, and unrelated extensions/initializers. Unrelated
/// `tree-sitter-swift` grammar gaps outside target extensions do not suppress shim emission,
/// while any CST error inside a target `Image`/`Color`/`String` extension, any `ERROR` node
/// spanning a target extension declaration, or any `ERROR` node mentioning `init` in a file
/// mentioning a target extension fails closed with `Err`. Non-target extensions containing CST
/// errors are still traversed so an unclosed error cannot swallow a following target extension.
pub fn detect_swiftui_resource_init_conflicts(
    source: &str,
) -> Result<Vec<SwiftUiResourceInitConflict>> {
    let tree = parse_swift_cst(source)?;
    let root = tree.root_node();
    check_cst_depth(root)?;

    let file_mentions_target_extension =
        root.has_error() && error_span_mentions_target_extension(source);

    let mut conflicts = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if is_comment_kind(node.kind()) {
            continue;
        }
        if node.is_error() {
            let err_text = &source[node.byte_range()];
            if error_span_mentions_target_extension(err_text)
                || (file_mentions_target_extension && contains_word(err_text, "init"))
            {
                bail!(
                    "Swift CST parse error while scanning for Image/Color/String extension conflicts"
                );
            }
        }
        if is_extension_decl(node, source) {
            let segs = extension_target_segments(node, source);
            if let Some(target) = classify_swiftui_extension_target(&segs) {
                if node.has_error() {
                    bail!("Swift CST parse error inside target Image/Color/String extension");
                }
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "class_body" {
                        let mut bc = ch.walk();
                        for member in ch.children(&mut bc) {
                            if member.kind() == "init_declaration" {
                                let params = collect_init_parameters(member, source);
                                if let Some(sig) = init_conflicts_for_target(target, &params) {
                                    let target_name = match target {
                                        SwiftUiResourceInitTarget::Image => "SwiftUI.Image",
                                        SwiftUiResourceInitTarget::Color => "SwiftUI.Color",
                                        SwiftUiResourceInitTarget::StringLocalized => {
                                            "Swift.String"
                                        }
                                    };
                                    conflicts.push(SwiftUiResourceInitConflict {
                                        target,
                                        line: member.start_position().row + 1,
                                        signature: format!("extension {target_name} {{ {sig} }}"),
                                    });
                                }
                            }
                        }
                    }
                }
                continue;
            }
            if !node.has_error() {
                continue;
            }
        }
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut c).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }

    Ok(conflicts)
}

fn unescape_swift_line_string_literal(raw_literal: &str) -> Option<String> {
    let inner = raw_literal.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let esc = chars.next()?;
        match esc {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            'u' => {
                if chars.next() != Some('{') {
                    return None;
                }
                let mut hex_digits = String::new();
                for hc in chars.by_ref() {
                    if hc == '}' {
                        break;
                    }
                    hex_digits.push(hc);
                }
                let cp = u32::from_str_radix(&hex_digits, 16).ok()?;
                out.push(char::from_u32(cp)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn find_descendant_by_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    if node.kind() == kind {
        return Some(node);
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if let Some(found) = find_descendant_by_kind(ch, kind) {
            return Some(found);
        }
    }
    None
}

fn collect_property_modifiers(prop: Node<'_>, source: &str) -> (bool, bool) {
    let mut is_static = false;
    let mut is_nonisolated = false;
    let mut c = prop.walk();
    for ch in prop.children(&mut c) {
        if ch.kind() == "modifiers" {
            let mut mc = ch.walk();
            for m in ch.children(&mut mc) {
                let text = source[m.byte_range()].trim();
                if text == "static" {
                    is_static = true;
                } else if text == "nonisolated" {
                    is_nonisolated = true;
                }
            }
        }
    }
    (is_static, is_nonisolated)
}

fn find_let_keyword_offset(prop: Node<'_>, source: &str) -> Option<usize> {
    let mut c = prop.walk();
    for ch in prop.children(&mut c) {
        if ch.kind() == "value_binding_pattern" {
            let mut vc = ch.walk();
            for sub in ch.children(&mut vc) {
                if source[sub.byte_range()].trim() == "let" {
                    return Some(sub.start_byte());
                }
            }
        } else if !ch.is_named() && source[ch.byte_range()].trim() == "let" {
            return Some(ch.start_byte());
        }
    }
    None
}

fn extract_property_identifier(prop: Node<'_>, source: &str) -> Option<String> {
    let mut c = prop.walk();
    for ch in prop.children(&mut c) {
        if ch.kind() == "pattern" {
            let ident = source[ch.byte_range()].trim();
            if !ident.is_empty() {
                return Some(ident.to_string());
            }
        }
    }
    None
}

fn parse_call_value_arg<'a, 't>(arg: Node<'t>, source: &'a str) -> Option<(&'a str, Node<'t>)> {
    let mut label: Option<&'a str> = None;
    let mut seen_colon = false;
    let mut value_node: Option<Node<'t>> = None;
    let mut c = arg.walk();
    for ch in arg.children(&mut c) {
        if is_comment_kind(ch.kind()) {
            continue;
        }
        let raw = source[ch.byte_range()].trim();
        if !seen_colon {
            if raw == ":" {
                seen_colon = true;
                continue;
            }
            if label.is_none() {
                label = Some(strip_backticks(raw));
            }
        } else if ch.is_named() {
            value_node = Some(ch);
            break;
        }
    }
    Some((label?, value_node?))
}

fn parse_asset_resource_call_args(
    call: Node<'_>,
    source: &str,
    expected_kind: GeneratedAssetSymbolKind,
) -> Option<(String, String, String, bool)> {
    let expected_type = match expected_kind {
        GeneratedAssetSymbolKind::ImageResource => "ImageResource",
        GeneratedAssetSymbolKind::ColorResource => "ColorResource",
    };
    let callee_text = call
        .child(0)
        .map(|n| source[n.byte_range()].trim())
        .unwrap_or("");
    if callee_text != expected_type
        && callee_text != format!("DeveloperToolsSupport.{expected_type}")
    {
        return None;
    }

    let suffix = find_descendant_by_kind(call, "call_suffix")?;
    let mut args = Vec::new();
    fn collect_value_args<'a>(n: Node<'a>, out: &mut Vec<Node<'a>>) {
        if n.kind() == "value_argument" {
            out.push(n);
            return;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            collect_value_args(ch, out);
        }
    }
    collect_value_args(suffix, &mut args);
    if args.len() != 2 {
        return None;
    }

    let (l0, v0) = parse_call_value_arg(args[0], source)?;
    let (l1, v1) = parse_call_value_arg(args[1], source)?;
    let is_thinnable = match l0 {
        "name" => false,
        "thinnableName" => true,
        _ => return None,
    };
    if l1 != "bundle" {
        return None;
    }
    let bundle_text = source[v1.byte_range()].trim();
    if bundle_text != "resourceBundle" {
        return None;
    }
    let literal_node = if v0.kind() == "line_string_literal" {
        v0
    } else {
        find_descendant_by_kind(v0, "line_string_literal")?
    };
    let raw_literal = source[literal_node.byte_range()].to_string();
    let unescaped = unescape_swift_line_string_literal(&raw_literal)?;
    Some((
        callee_text.to_string(),
        unescaped,
        raw_literal,
        is_thinnable,
    ))
}

fn is_actool_thinnable_init(init_node: Node<'_>, source: &str) -> bool {
    let params = collect_init_parameters(init_node, source);
    params.len() == 2
        && params[0].external_label == Some("thinnableName")
        && params[1].external_label == Some("bundle")
}

fn collect_asset_bindings_in_body(
    body: Node<'_>,
    source: &str,
    kind: GeneratedAssetSymbolKind,
    out: &mut Vec<GeneratedAssetSymbolBinding>,
    unrecognized_static_members: &mut Vec<String>,
    non_thinnable_extension_members: &mut usize,
) {
    let mut c = body.walk();
    for member in body.children(&mut c) {
        if !member.is_named() || is_comment_kind(member.kind()) {
            continue;
        }
        match member.kind() {
            "class_declaration" => {
                // Nested `enum Namespace { ... }` inside `extension ImageResource` / `ColorResource`.
                let mut nc = member.walk();
                for sub in member.children(&mut nc) {
                    if matches!(sub.kind(), "enum_class_body" | "class_body") {
                        collect_asset_bindings_in_body(
                            sub,
                            source,
                            kind,
                            out,
                            unrecognized_static_members,
                            non_thinnable_extension_members,
                        );
                    }
                }
            }
            "init_declaration" => {
                if !is_actool_thinnable_init(member, source) {
                    *non_thinnable_extension_members += 1;
                }
            }
            "property_declaration" => {
                let (is_static, has_nonisolated_modifier) =
                    collect_property_modifiers(member, source);
                if !is_static {
                    *non_thinnable_extension_members += 1;
                    continue;
                }
                let line = member.start_position().row + 1;
                let swift_identifier = extract_property_identifier(member, source);
                let Some(let_keyword_start) = find_let_keyword_offset(member, source) else {
                    let ident = swift_identifier.as_deref().unwrap_or("<unknown>");
                    unrecognized_static_members.push(format!("line {line}: static var {ident}"));
                    continue;
                };
                let Some(swift_identifier) = swift_identifier else {
                    unrecognized_static_members.push(format!("line {line}: <unknown>"));
                    continue;
                };
                let Some(call) = find_descendant_by_kind(member, "call_expression") else {
                    unrecognized_static_members.push(format!("line {line}: {swift_identifier}"));
                    continue;
                };
                let Some((callee_type, compiled_name, compiled_name_literal, is_thinnable)) =
                    parse_asset_resource_call_args(call, source, kind)
                else {
                    unrecognized_static_members.push(format!("line {line}: {swift_identifier}"));
                    continue;
                };
                out.push(GeneratedAssetSymbolBinding {
                    kind,
                    callee_type,
                    decl_start: member.start_byte(),
                    decl_end: member.end_byte(),
                    let_keyword_start,
                    swift_identifier,
                    compiled_name,
                    compiled_name_literal,
                    is_thinnable,
                    has_nonisolated_modifier,
                });
            }
            "function_declaration" => {
                let (is_static, _) = collect_property_modifiers(member, source);
                if is_static {
                    let line = member.start_position().row + 1;
                    let fn_name = member
                        .child_by_field_name("name")
                        .map(|n| source[n.byte_range()].trim())
                        .unwrap_or("<unknown>");
                    unrecognized_static_members.push(format!("line {line}: static func {fn_name}"));
                } else {
                    *non_thinnable_extension_members += 1;
                }
            }
            _ => {
                *non_thinnable_extension_members += 1;
            }
        }
    }
}

/// Fail-closed CST scan of `GeneratedAssetSymbols.swift` returning matched `static let` bindings,
/// the count of `extension (DeveloperToolsSupport.)?(ImageResource|ColorResource)` declarations
/// inspected, and any unrecognized `static` members (`static let`, `static var`, `static func`)
/// inside those extensions (`XCL-REL-052`).
pub fn scan_generated_asset_symbols(source: &str) -> Result<GeneratedAssetSymbolsScan> {
    let tree = parse_swift_cst(source)?;
    let root = tree.root_node();
    if root.has_error() {
        bail!("Swift CST parse error in GeneratedAssetSymbols.swift");
    }
    check_cst_depth(root)?;

    let mut bindings = Vec::new();
    let mut resource_extension_count = 0usize;
    let mut unrecognized_static_members = Vec::new();
    let mut non_thinnable_extension_members = 0usize;
    let mut c = root.walk();
    for child in root.children(&mut c) {
        if !is_extension_decl(child, source) {
            continue;
        }
        let segs = extension_target_segments(child, source);
        let Some(kind) = classify_asset_resource_extension_target(&segs) else {
            continue;
        };
        resource_extension_count += 1;
        let mut ec = child.walk();
        for sub in child.children(&mut ec) {
            if sub.kind() == "class_body" {
                collect_asset_bindings_in_body(
                    sub,
                    source,
                    kind,
                    &mut bindings,
                    &mut unrecognized_static_members,
                    &mut non_thinnable_extension_members,
                );
            }
        }
    }
    bindings.sort_by_key(|b| b.decl_start);
    Ok(GeneratedAssetSymbolsScan {
        bindings,
        resource_extension_count,
        unrecognized_static_members,
        non_thinnable_extension_members,
    })
}

/// Fail-closed CST extraction of every `static let` binding inside
/// `extension (DeveloperToolsSupport.)?(ImageResource|ColorResource)` (including nested `enum`
/// namespaces) in an `actool`-generated `GeneratedAssetSymbols.swift` file.
pub fn extract_generated_asset_symbol_bindings(
    source: &str,
) -> Result<Vec<GeneratedAssetSymbolBinding>> {
    Ok(scan_generated_asset_symbols(source)?.bindings)
}
