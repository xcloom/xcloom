//! Shared `tree-sitter-swift` CST parsing and analysis helpers.
//!
//! Single canonical Swift syntax engine shared across `xcloom-sim` (import scanning),
//! `xcloom-direct` (fail-closed ABI-erased source surface extraction), and `xcloom-canvas`
//! (SwiftUI modifier AST inspection and exact byte-span rewriting).

use anyhow::{anyhow, bail, Result};
use std::cell::RefCell;
use std::collections::BTreeSet;
pub use tree_sitter;
use tree_sitter::{Node, Parser, Tree};

#[path = "swift_syntax_layout.rs"]
mod layout;
pub use layout::{
    changed_swift_type_skeletons, extract_swift_branch_safety_surface,
    swift_source_has_appex_entry_point, SwiftBranchSafetySurface,
};

#[path = "swift_syntax_resource.rs"]
mod resource;
#[cfg(test)]
#[path = "swift_syntax_resource_tests.rs"]
mod resource_tests;
pub use resource::{
    detect_swiftui_resource_init_conflicts, extract_generated_asset_symbol_bindings,
    scan_generated_asset_symbols, GeneratedAssetSymbolBinding, GeneratedAssetSymbolKind,
    GeneratedAssetSymbolsScan, SwiftUiResourceInitConflict, SwiftUiResourceInitTarget,
};

/// Upper bound on input Swift source size accepted by [`parse_swift_cst`] (8 MiB).
pub const MAX_SWIFT_CST_BYTES: usize = 8 * 1024 * 1024;

thread_local! {
    static SWIFT_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
}

fn new_swift_parser() -> Result<Parser> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_swift::LANGUAGE.into())
        .map_err(|e| anyhow!("initializing tree-sitter-swift language failed: {e}"))?;
    Ok(parser)
}

/// Parse Swift source text into a real `tree-sitter-swift` Concrete Syntax Tree (CST).
///
/// Rejects inputs exceeding [`MAX_SWIFT_CST_BYTES`] to keep memory and latency bounded.
pub fn parse_swift_cst(source: &str) -> Result<Tree> {
    if source.len() > MAX_SWIFT_CST_BYTES {
        bail!(
            "Swift source exceeds {} byte CST parse limit ({} bytes)",
            MAX_SWIFT_CST_BYTES,
            source.len()
        );
    }

    SWIFT_PARSER.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            if guard.is_none() {
                *guard = Some(new_swift_parser()?);
            }
            let parser = guard
                .as_mut()
                .expect("thread-local Swift parser initialized");
            return parser
                .parse(source, None)
                .ok_or_else(|| anyhow!("tree-sitter-swift returned no syntax tree"));
        }
        let mut fallback = new_swift_parser()?;
        fallback
            .parse(source, None)
            .ok_or_else(|| anyhow!("tree-sitter-swift returned no syntax tree"))
    })
}

fn strip_backticks(raw: &str) -> &str {
    raw.trim().trim_matches('`')
}

fn first_simple_identifier_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() == "simple_identifier" {
        let text = strip_backticks(&source[node.byte_range()]);
        return (!text.is_empty()).then_some(text);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = first_simple_identifier_text(child, source) {
            return Some(found);
        }
    }
    None
}

fn collect_imports_from_node(
    node: Node<'_>,
    source: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    match node.kind() {
        // Never treat comments, strings, or bodies of syntax errors as real imports.
        "comment"
        | "multiline_comment"
        | "line_string_literal"
        | "multi_line_string_literal"
        | "raw_string_literal"
        | "ERROR" => return,
        "import_declaration" => {
            if node.has_error() {
                return;
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "identifier" {
                    if let Some(module_name) = first_simple_identifier_text(child, source)
                        && seen.insert(module_name.to_string())
                    {
                        out.push(module_name.to_string());
                    }
                    break;
                }
            }
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_imports_from_node(child, source, seen, out);
    }
}

/// Extract deduplicated top-level Swift module names from real `import_declaration` CST nodes.
///
/// Handles `@_exported import`, `@preconcurrency import`, access-modified imports (`public import`),
/// and scoped declarations (`import struct Foo.Bar` -> `"Foo"`), while automatically ignoring
/// comments and string literals. Works cleanly even on truncated file prefixes by relying on
/// `tree-sitter-swift` error recovery and skipping errored `import_declaration` subtrees.
pub fn extract_swift_imports(source: &str) -> Vec<String> {
    let Ok(tree) = parse_swift_cst(source) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    collect_imports_from_node(tree.root_node(), source, &mut seen, &mut out);
    out
}

fn update_cond_directive_stack(
    node: Node<'_>,
    source: &str,
    cond_stack: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, String)>,
) -> bool {
    let mut normalized = String::new();
    push_canonical_tokens(node, source, &mut normalized);
    let d = normalized.trim();
    if d.starts_with("#if") {
        cond_stack.push(d.to_string());
        if d.contains("canImport") {
            out.push((cond_stack.clone(), format!("DIRECTIVE:{d}")));
        }
        true
    } else if d.starts_with("#elseif") || d.starts_with("#else") {
        let Some(last) = cond_stack.last_mut() else {
            return false;
        };
        last.push('|');
        last.push_str(d);
        if d.contains("canImport") {
            out.push((cond_stack.clone(), format!("DIRECTIVE:{d}")));
        }
        true
    } else if d.starts_with("#endif") {
        cond_stack.pop().is_some()
    } else {
        true
    }
}

fn collect_conditional_imports_strict(
    node: Node<'_>,
    source: &str,
    cond_stack: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, String)>,
) -> bool {
    match node.kind() {
        "comment"
        | "multiline_comment"
        | "line_string_literal"
        | "multi_line_string_literal"
        | "raw_string_literal" => return true,
        "ERROR" => return false,
        "directive" => {
            return update_cond_directive_stack(node, source, cond_stack, out);
        }
        "import_declaration" => {
            if node.has_error() {
                return false;
            }
            let mut canonical = String::new();
            push_canonical_tokens(node, source, &mut canonical);
            let trimmed = canonical.trim();
            if trimmed.is_empty() {
                return false;
            }
            out.push((cond_stack.clone(), trimmed.to_string()));
            return true;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !collect_conditional_imports_strict(child, source, cond_stack, out) {
            return false;
        }
    }
    true
}

/// Fail-closed CST extraction of ordered `(cond_stack, import_or_canImport)` tuples for a Swift
/// source file.
///
/// Uses `tree-sitter-swift` to associate every `import_declaration` (and any `canImport(...)`
/// conditional directive) with its exact active `#if`/`#elseif`/`#else` branch stack while
/// ignoring comments, whitespace, and non-import function/type bodies.
///
/// Returns `None` whenever `source` exceeds [`MAX_SWIFT_CST_BYTES`], contains any CST syntax
/// error (`root.has_error()`), or has unbalanced `#if`/`#else`/`#endif` directives so callers
/// (such as explicit-module scan caches) fail closed to a live compiler scan.
pub fn extract_swift_conditional_imports_strict(
    source: &str,
) -> Option<Vec<(Vec<String>, String)>> {
    let tree = parse_swift_cst(source).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut cond_stack = Vec::new();
    let mut out = Vec::new();
    if !collect_conditional_imports_strict(root, source, &mut cond_stack, &mut out) {
        return None;
    }
    if !cond_stack.is_empty() {
        return None;
    }
    Some(out)
}

/// Returns `true` if `source` contains a real Swift identifier matching `target` outside comments
/// and string literal text.
pub fn swift_source_contains_identifier(source: &str, target: &str) -> bool {
    if target.is_empty() || !source.contains(target) {
        return false;
    }
    let Ok(tree) = parse_swift_cst(source) else {
        return false;
    };
    fn walk(node: Node<'_>, source: &str, target: &str) -> bool {
        match node.kind() {
            "comment"
            | "multiline_comment"
            | "line_str_text"
            | "multi_line_str_text"
            | "raw_str_part" => return false,
            "simple_identifier" if strip_backticks(&source[node.byte_range()]) == target => {
                return true;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if walk(child, source, target) {
                return true;
            }
        }
        false
    }
    walk(tree.root_node(), source, target)
}

// ---------------------------------------------------------------------------
// Fail-Closed Canonical Swift ABI-Erased Source Surface Extractor
// ---------------------------------------------------------------------------

fn is_abi_erased_body_attr(attr: &str) -> bool {
    matches!(
        attr,
        "@inlinable"
            | "@_transparent"
            | "@_alwaysEmitIntoClient"
            | "@_spi"
            | "@_effects"
            | "@_specialize"
            | "@inline"
            | "@_cdecl"
            | "@_silgen_name"
            | "@_extern"
            | "@_exported"
    )
}

fn is_magic_default_ident(ident: &str) -> bool {
    matches!(
        ident,
        "#file"
            | "#fileID"
            | "#filePath"
            | "#line"
            | "#column"
            | "#function"
            | "#dsohandle"
            | "#isolation"
    )
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "multiline_comment")
}

fn is_string_text_kind(kind: &str) -> bool {
    matches!(
        kind,
        "line_str_text" | "multi_line_str_text" | "raw_str_part" | "raw_str_end_part"
    )
}

/// Built-in Apple / Swift attributes that never rewrite a non-inlinable function or accessor body
/// into a caller-visible ABI or inlineable SIL body. Unknown attached attributes (`@MyMacro`)
/// fail closed so peer/member/body macros are captured verbatim.
///
/// Accepts either `"@State"` or `"State"` so callers across crates share one canonical allowlist.
pub fn is_safe_non_body_macro_attr(attr: &str) -> bool {
    let bare = attr.strip_prefix('@').unwrap_or(attr);
    matches!(
        bare,
        "available"
            | "discardableResult"
            | "MainActor"
            | "Sendable"
            | "objc"
            | "nonobjc"
            | "objcMembers"
            | "IBAction"
            | "IBOutlet"
            | "IBInspectable"
            | "IBDesignable"
            | "NSManaged"
            | "preconcurrency"
            | "ViewBuilder"
            | "ToolbarContentBuilder"
            | "CommandsBuilder"
            | "SceneBuilder"
            | "TableColumnBuilder"
            | "TableRowBuilder"
            | "ChartContentBuilder"
            | "StringBuilder"
            | "ArrayBuilder"
            | "escaping"
            | "autoclosure"
            | "unchecked"
            | "frozen"
            | "usableFromInline"
            | "warn_unqualified_access"
            | "dynamicCallable"
            | "dynamicMemberLookup"
            | "propertyWrapper"
            | "resultBuilder"
            | "globalActor"
            | "rethrows"
            | "testable"
            | "implementationOnly"
            | "retroactive"
            | "unknown"
            | "exclusivity"
            | "UIApplicationMain"
            | "NSApplicationMain"
            | "main"
            | "AppStorage"
            | "State"
            | "Binding"
            | "ObservedObject"
            | "StateObject"
            | "EnvironmentObject"
            | "Environment"
            | "FocusedValue"
            | "FocusedBinding"
            | "FocusState"
            | "GestureState"
            | "Namespace"
            | "ScaledMetric"
            | "SceneStorage"
            | "FetchRequest"
            | "SectionedFetchRequest"
            | "Query"
            | "Bindable"
            | "Published"
            | "Observable"
            | "Model"
            | "Transient"
            | "Attribute"
            | "Relationship"
            | "Entry"
            | "Previewable"
            | "concurrent"
            | "ObservationIgnored"
            | "ObservationTracked"
    )
}

/// Extract `@name` (taking the leaf identifier for module-qualified `@SwiftUI.State`) from a
/// tree-sitter `attribute` node, ignoring any `(...)` arguments.
fn extract_attribute_name(node: Node<'_>, source: &str) -> Option<String> {
    let raw = source[node.byte_range()].trim_start();
    let rest = raw.strip_prefix('@')?;
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.')
        .count();
    let ident = &rest[..end];
    let leaf = ident.rsplit('.').next().unwrap_or(ident);
    (!leaf.is_empty()).then(|| format!("@{leaf}"))
}

#[derive(Default)]
struct DeclModifierInfo {
    has_abi_erased_attr: bool,
    has_objc: bool,
    has_final: bool,
    has_static: bool,
    has_class: bool,
    has_private: bool,
    has_convenience: bool,
    has_required: bool,
    has_any_attribute: bool,
    has_unknown_attached_macro_attr: bool,
}

impl DeclModifierInfo {
    fn preserves_body(&self) -> bool {
        self.has_abi_erased_attr || self.has_unknown_attached_macro_attr
    }
}

fn scan_modifier_node(node: Node<'_>, source: &str, info: &mut DeclModifierInfo) {
    match node.kind() {
        "attribute" => {
            info.has_any_attribute = true;
            if let Some(name) = extract_attribute_name(node, source) {
                let is_inline_never = name == "@inline" && {
                    let compact: String = source[node.byte_range()]
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    compact == "@inline(never)"
                };
                if !is_inline_never && is_abi_erased_body_attr(&name) {
                    info.has_abi_erased_attr = true;
                } else if !is_inline_never && !is_safe_non_body_macro_attr(&name) {
                    info.has_unknown_attached_macro_attr = true;
                }
                if name == "@objc" {
                    info.has_objc = true;
                }
            } else {
                info.has_unknown_attached_macro_attr = true;
            }
        }
        "modifiers" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                scan_modifier_node(child, source, info);
            }
        }
        "inheritance_modifier" => {
            if source[node.byte_range()].trim() == "final" {
                info.has_final = true;
            }
        }
        "property_modifier" | "member_modifier" | "function_modifier" => {
            match source[node.byte_range()].trim() {
                "static" => info.has_static = true,
                "class" => info.has_class = true,
                "convenience" => info.has_convenience = true,
                "required" => info.has_required = true,
                _ => {}
            }
        }
        "visibility_modifier" => {
            if matches!(source[node.byte_range()].trim(), "private" | "fileprivate") {
                info.has_private = true;
            }
        }
        _ => match source[node.byte_range()].trim() {
            "final" => info.has_final = true,
            "static" => info.has_static = true,
            "class" => info.has_class = true,
            "convenience" => info.has_convenience = true,
            "required" => info.has_required = true,
            "private" | "fileprivate" => info.has_private = true,
            _ => {}
        },
    }
}

fn inspect_decl_modifiers(node: Node<'_>, source: &str) -> DeclModifierInfo {
    let mut info = DeclModifierInfo::default();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if matches!(
            child.kind(),
            "modifiers"
                | "attribute"
                | "inheritance_modifier"
                | "property_modifier"
                | "member_modifier"
                | "visibility_modifier"
                | "function_modifier"
                | "mutation_modifier"
                | "ownership_modifier"
                | "property_behavior_modifier"
        ) {
            scan_modifier_node(child, source, &mut info);
        }
    }
    info
}

fn push_canonical_tokens(node: Node<'_>, source: &str, out: &mut String) {
    let kind = node.kind();
    if is_comment_kind(kind) {
        return;
    }
    if node.child_count() == 0 {
        let raw = &source[node.byte_range()];
        if is_string_text_kind(kind) {
            if !raw.is_empty() {
                out.push(' ');
                out.push_str(raw);
            }
            return;
        }
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            out.push(' ');
            out.push_str(trimmed);
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        push_canonical_tokens(child, source, out);
    }
}

fn push_canonical_tokens_excluding(
    node: Node<'_>,
    source: &str,
    skip_node_ids: &[usize],
    out: &mut String,
) {
    if skip_node_ids.contains(&node.id()) || is_comment_kind(node.kind()) {
        return;
    }
    if node.child_count() == 0 {
        push_canonical_tokens(node, source, out);
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        push_canonical_tokens_excluding(child, source, skip_node_ids, out);
    }
}

fn node_contains_magic_default_ident(node: Node<'_>, source: &str) -> bool {
    let kind = node.kind();
    if is_comment_kind(kind) || is_string_text_kind(kind) {
        return false;
    }
    let raw = source[node.byte_range()].trim();
    if is_magic_default_ident(raw) {
        return true;
    }
    if node.child_count() == 0 {
        return false;
    }
    // Handle `#` token immediately followed by identifier token (e.g. `#isolation` parsed as
    // `#` + `simple_identifier` or `macro_invocation`).
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
    for win in children.windows(2) {
        if source[win[0].byte_range()].trim() == "#" {
            let combined = format!("#{}", source[win[1].byte_range()].trim());
            if is_magic_default_ident(&combined) {
                return true;
            }
        }
    }
    for child in children {
        if node_contains_magic_default_ident(child, source) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContainerScope {
    TopLevel,
    Struct,
    FinalClass,
    ObjcEnum,
    Enum,
    NonFinalClass,
    Extension,
    Protocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComputedBlockKind {
    /// Block contains only `willSet` / `didSet` observers (no getter/setter/modify/statements):
    /// the enclosing `property_declaration` is a stored property!
    ObserverOnly,
    /// Block defines a computed getter/setter/modify or shorthand getter (no stored field).
    ComputedAccessor,
    /// Block contains `#if` directives, unknown accessors, or is empty -> fail closed.
    UnknownOrDirective,
}

fn is_known_concrete_non_generic_type_name(name: &str) -> bool {
    let bare = name.rsplit('.').next().unwrap_or(name);
    matches!(
        bare,
        "Int"
            | "Int8"
            | "Int16"
            | "Int32"
            | "Int64"
            | "UInt"
            | "UInt8"
            | "UInt16"
            | "UInt32"
            | "UInt64"
            | "Float"
            | "Float16"
            | "Float32"
            | "Float64"
            | "Double"
            | "CGFloat"
            | "Bool"
            | "String"
            | "Character"
            | "Substring"
            | "StaticString"
            | "Void"
            | "Never"
            | "UUID"
            | "Date"
            | "URL"
            | "Data"
            | "Decimal"
            | "TimeInterval"
            | "Duration"
            | "AnyObject"
            | "AnyHashable"
    )
}

/// Returns `true` ONLY when `node` is an unambiguously concrete type expression whose storage
/// layout cannot change when the RHS initializer changes (e.g. `Int`, `String?`, `[Int]`,
/// `Array<Int>`, `(Int, String)`).
///
/// Fails closed (`false`) on `_` placeholders (`Array<_>`), `some` opaque types, and bare
/// unparameterized generic/user types (`Optional`, `Array`, `Dictionary`, `Box`), so stored
/// properties like `private var o: Optional = 1` -> `= "x"` hash their full RHS tokens!
fn type_node_is_concrete_for_init_skip(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "type_annotation" => {
            let mut saw_type = false;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if is_comment_kind(child.kind()) || source[child.byte_range()].trim() == ":" {
                    continue;
                }
                saw_type = true;
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            saw_type
        }
        "optional_type" | "implicitly_unwrapped_optional_type" | "array_type" => {
            let mut saw_inner = false;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let raw = source[child.byte_range()].trim();
                if is_comment_kind(child.kind()) || matches!(raw, "?" | "!" | "[" | "]") {
                    continue;
                }
                saw_inner = true;
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            saw_inner
        }
        "dictionary_type" => {
            let mut count = 0usize;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let raw = source[child.byte_range()].trim();
                if is_comment_kind(child.kind()) || matches!(raw, "[" | ":" | "]") {
                    continue;
                }
                count += 1;
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            count == 2
        }
        "tuple_type" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let raw = source[child.byte_range()].trim();
                if is_comment_kind(child.kind()) || matches!(raw, "(" | "," | ")") {
                    continue;
                }
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            true
        }
        "tuple_type_item" => {
            let mut saw_type = false;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if is_comment_kind(child.kind())
                    || child.kind() == "simple_identifier"
                    || source[child.byte_range()].trim() == ":"
                {
                    continue;
                }
                saw_type = true;
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            saw_type
        }
        "function_type" => {
            let mut saw_return = false;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let raw = source[child.byte_range()].trim();
                if is_comment_kind(child.kind())
                    || matches!(
                        raw,
                        "(" | ")" | "," | "->" | "throws" | "async" | "rethrows"
                    )
                    || matches!(child.kind(), "attribute" | "modifiers")
                {
                    continue;
                }
                saw_return = true;
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            saw_return
        }
        "user_type" => {
            let mut segments: Vec<Node<'_>> = Vec::new();
            let mut type_args: Vec<Node<'_>> = Vec::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if is_comment_kind(child.kind()) || source[child.byte_range()].trim() == "." {
                    continue;
                }
                match child.kind() {
                    "type_identifier" | "simple_identifier" => segments.push(child),
                    "type_arguments" => type_args.push(child),
                    _ => return false,
                }
            }
            if !type_args.is_empty() {
                // Parameterized generic (`Array<Int>`, `Box<String>`, `Swift.Optional<Int>`):
                // require every type argument to be concrete and reject placeholder `_`.
                return type_args
                    .into_iter()
                    .all(|ta| type_node_is_concrete_for_init_skip(ta, source));
            }
            if segments.is_empty() {
                return false;
            }
            let full_name: String = segments
                .iter()
                .map(|s| source[s.byte_range()].trim())
                .collect::<Vec<_>>()
                .join(".");
            is_known_concrete_non_generic_type_name(&full_name)
        }
        "type_arguments" => {
            let mut saw_arg = false;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let raw = source[child.byte_range()].trim();
                if is_comment_kind(child.kind()) || matches!(raw, "<" | "," | ">") {
                    continue;
                }
                saw_arg = true;
                if !type_node_is_concrete_for_init_skip(child, source) {
                    return false;
                }
            }
            saw_arg
        }
        _ => false,
    }
}

struct PropertyDeclInfo<'a> {
    is_var: bool,
    type_ann_node: Option<Node<'a>>,
    pattern_count: usize,
    computed_block: Option<Node<'a>>,
    block_kind: Option<ComputedBlockKind>,
    willset_block: Option<Node<'a>>,
    init_value: Option<Node<'a>>,
    is_stored: bool,
}

/// Canonical stored-vs-computed property classifier shared by [`AbiSurfaceExtractor`] and
/// [`layout::extract_swift_branch_safety_surface`].
fn classify_property_decl<'a>(node: Node<'a>, source: &str) -> PropertyDeclInfo<'a> {
    let mut is_var = false;
    let mut type_ann_node: Option<Node<'a>> = None;
    let mut pattern_count = 0usize;
    let mut computed_block = None;
    let mut willset_block = None;
    let mut init_value = None;
    let mut cursor = node.walk();
    for (idx, child) in node.children(&mut cursor).enumerate() {
        match child.kind() {
            "value_binding_pattern" => {
                if source[child.byte_range()]
                    .split_whitespace()
                    .any(|w| w == "var")
                {
                    is_var = true;
                }
            }
            "type_annotation" => type_ann_node = Some(child),
            "pattern" => {
                pattern_count += 1;
                let mut pc = child.walk();
                for sub in child.children(&mut pc) {
                    if sub.kind() == "type_annotation" {
                        type_ann_node = Some(sub);
                    }
                }
            }
            "computed_property" => computed_block = Some(child),
            "willset_didset_block" => willset_block = Some(child),
            _ => {
                if node.field_name_for_child(idx as u32) == Some("value") {
                    init_value = Some(child);
                }
            }
        }
    }
    let block_kind = computed_block.map(|b| classify_computed_property_block(b, source));
    let is_stored = init_value.is_some()
        || willset_block.is_some()
        || computed_block.is_none()
        || matches!(
            block_kind,
            Some(ComputedBlockKind::ObserverOnly | ComputedBlockKind::UnknownOrDirective)
        );
    PropertyDeclInfo {
        is_var,
        type_ann_node,
        pattern_count,
        computed_block,
        block_kind,
        willset_block,
        init_value,
        is_stored,
    }
}

fn statements_has_directive_and_accessor_or_observer(statements: Node<'_>, source: &str) -> bool {
    let mut saw_directive = false;
    let mut saw_accessor_or_observer = false;
    let mut sc = statements.walk();
    for stmt in statements.children(&mut sc) {
        match stmt.kind() {
            "directive" => saw_directive = true,
            "willset_clause"
            | "didset_clause"
            | "willset_didset_block"
            | "computed_getter"
            | "computed_setter"
            | "computed_modify" => saw_accessor_or_observer = true,
            "call_expression" | "simple_identifier" => {
                let first_ident = if stmt.kind() == "simple_identifier" {
                    Some(source[stmt.byte_range()].trim())
                } else {
                    let mut cc = stmt.walk();
                    stmt.children(&mut cc)
                        .find(|ch| !is_comment_kind(ch.kind()))
                        .filter(|ch| ch.kind() == "simple_identifier")
                        .map(|ch| source[ch.byte_range()].trim())
                };
                if matches!(
                    first_ident,
                    Some("get" | "set" | "_modify" | "_read" | "willSet" | "didSet")
                ) {
                    saw_accessor_or_observer = true;
                }
            }
            _ => {}
        }
    }
    saw_directive && saw_accessor_or_observer
}

fn classify_computed_property_block(block: Node<'_>, source: &str) -> ComputedBlockKind {
    let mut saw_observer = false;
    let mut saw_accessor = false;
    let mut saw_shorthand = false;
    let mut cursor = block.walk();
    for child in block.children(&mut cursor) {
        match child.kind() {
            "comment" | "multiline_comment" | "{" | "}" => {}
            "directive" => return ComputedBlockKind::UnknownOrDirective,
            "willset_clause" | "didset_clause" | "willset_didset_block" => {
                saw_observer = true;
            }
            "computed_getter" | "computed_setter" | "computed_modify" => {
                saw_accessor = true;
            }
            "statements" => {
                if statements_has_directive_and_accessor_or_observer(child, source) {
                    return ComputedBlockKind::UnknownOrDirective;
                }
                saw_shorthand = true;
            }
            _ => {
                saw_shorthand = true;
            }
        }
    }
    if saw_observer && !saw_accessor && !saw_shorthand {
        ComputedBlockKind::ObserverOnly
    } else if !saw_observer && (saw_accessor || saw_shorthand) {
        ComputedBlockKind::ComputedAccessor
    } else {
        ComputedBlockKind::UnknownOrDirective
    }
}

struct AbiSurfaceExtractor<'a> {
    source: &'a str,
    depth: usize,
    cond_stack: Vec<String>,
    out: String,
}

impl<'a> AbiSurfaceExtractor<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            depth: 0,
            cond_stack: Vec::new(),
            out: String::from("xcloom-swift-abi-cst-v2\n"),
        }
    }

    fn push_record_header(&mut self, tag: &str) {
        self.out.push_str(tag);
        self.out.push('@');
        self.out.push_str(&self.depth.to_string());
        if !self.cond_stack.is_empty() {
            self.out.push('[');
            for (idx, cond) in self.cond_stack.iter().enumerate() {
                if idx > 0 {
                    self.out.push(';');
                }
                self.out.push_str(cond);
            }
            self.out.push(']');
        }
        self.out.push(':');
    }

    fn update_directive(&mut self, node: Node<'_>) {
        let mut normalized = String::new();
        push_canonical_tokens(node, self.source, &mut normalized);
        let d = normalized.trim();
        if d.starts_with("#if") {
            self.cond_stack.push(d.to_string());
        } else if d.starts_with("#elseif") || d.starts_with("#else") {
            if let Some(last) = self.cond_stack.last_mut() {
                last.push('|');
                last.push_str(d);
            }
        } else if d.starts_with("#endif") {
            self.cond_stack.pop();
        }
    }

    fn scan_magic_defaults(&mut self, decl: Node<'_>, skip_ids: &[usize]) {
        let mut cursor = decl.walk();
        for (idx, child) in decl.children(&mut cursor).enumerate() {
            if skip_ids.contains(&child.id()) || is_comment_kind(child.kind()) {
                continue;
            }
            let field_name = decl.field_name_for_child(idx as u32);
            let is_default_val = field_name == Some("default_value")
                || child.kind() == "default_value"
                || (decl.kind() == "parameter" && field_name == Some("default_value"));
            if is_default_val {
                if node_contains_magic_default_ident(child, self.source) {
                    self.push_record_header("MAGICDEF");
                    push_canonical_tokens(child, self.source, &mut self.out);
                    self.out.push('\n');
                }
            } else if child.kind() == "parameter" {
                self.scan_magic_defaults(child, skip_ids);
            }
        }
    }

    fn visit_accessor_children(
        &mut self,
        parent: Node<'_>,
        emit_skeleton: bool,
        found_explicit: &mut bool,
    ) {
        let mut cursor = parent.walk();
        for child in parent.children(&mut cursor) {
            match child.kind() {
                "directive" => self.update_directive(child),
                "willset_didset_block" => {
                    *found_explicit = true;
                    self.visit_accessor_children(child, emit_skeleton, found_explicit);
                }
                "computed_getter" | "computed_setter" | "computed_modify" | "willset_clause"
                | "didset_clause" => {
                    *found_explicit = true;
                    let mods = inspect_decl_modifiers(child, self.source);
                    if mods.has_abi_erased_attr || mods.has_unknown_attached_macro_attr {
                        self.push_record_header("DECL");
                        push_canonical_tokens(child, self.source, &mut self.out);
                        self.out.push('\n');
                    } else if emit_skeleton {
                        let mut skip = Vec::new();
                        let mut c2 = child.walk();
                        for sub in child.children(&mut c2) {
                            if matches!(sub.kind(), "statements" | "function_body")
                                || matches!(self.source[sub.byte_range()].trim(), "{" | "}")
                            {
                                skip.push(sub.id());
                            }
                        }
                        self.push_record_header("ACC");
                        push_canonical_tokens_excluding(child, self.source, &skip, &mut self.out);
                        self.out.push('\n');
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_accessor_block(&mut self, block: Node<'_>, emit_skeleton: bool) {
        if emit_skeleton {
            self.push_record_header("ACC_BLOCK_START");
            self.out.push('\n');
        }
        let saved_depth = self.depth;
        self.depth += 1;
        let saved_cond_len = self.cond_stack.len();
        let mut found_explicit = false;
        self.visit_accessor_children(block, emit_skeleton, &mut found_explicit);
        self.cond_stack.truncate(saved_cond_len);
        self.depth = saved_depth;
        if emit_skeleton {
            if !found_explicit {
                self.push_record_header("SHORTHAND_GET");
                self.out.push('\n');
            }
            self.push_record_header("ACC_BLOCK_END");
            self.out.push('\n');
        }
    }

    fn walk_children(&mut self, parent: Node<'_>, scope: ContainerScope) {
        let mut cursor = parent.walk();
        for child in parent.children(&mut cursor) {
            self.visit_node(child, scope);
        }
    }

    fn visit_node(&mut self, node: Node<'_>, scope: ContainerScope) {
        let kind = node.kind();
        if is_comment_kind(kind) {
            return;
        }
        match kind {
            "directive" => {
                self.update_directive(node);
            }
            "ERROR" => {
                self.visit_bodyless_ffi_error(node);
            }
            "typealias_declaration"
            | "associatedtype_declaration"
            | "operator_declaration"
            | "precedence_group_declaration"
            | "macro_declaration" => {
                self.push_record_header("KW");
                push_canonical_tokens(node, self.source, &mut self.out);
                self.out.push('\n');
            }
            "import_declaration" => {
                let mods = inspect_decl_modifiers(node, self.source);
                if mods.has_abi_erased_attr {
                    self.push_record_header("DECL");
                    push_canonical_tokens(node, self.source, &mut self.out);
                    self.out.push('\n');
                }
            }
            "class_declaration" => {
                let mods = inspect_decl_modifiers(node, self.source);
                if mods.has_abi_erased_attr || mods.has_unknown_attached_macro_attr {
                    self.push_record_header("DECL");
                    push_canonical_tokens(node, self.source, &mut self.out);
                    self.out.push('\n');
                    return;
                }
                let decl_kind = node
                    .child_by_field_name("declaration_kind")
                    .map(|k| self.source[k.byte_range()].trim())
                    .unwrap_or("");
                let body = node.child_by_field_name("body");
                let skip_ids: Vec<usize> = body.into_iter().map(|b| b.id()).collect();

                let (header_tag, inner_scope) =
                    if matches!(decl_kind, "class" | "actor") && !mods.has_final {
                        ("VTABLE_TYPE", ContainerScope::NonFinalClass)
                    } else if decl_kind == "enum" && mods.has_objc {
                        ("OBJC_ENUM", ContainerScope::ObjcEnum)
                    } else if decl_kind == "enum" {
                        ("ENUM_TYPE", ContainerScope::Enum)
                    } else if decl_kind == "struct" {
                        ("STRUCT_TYPE", ContainerScope::Struct)
                    } else if matches!(decl_kind, "class" | "actor") {
                        ("FINAL_TYPE", ContainerScope::FinalClass)
                    } else if decl_kind == "extension" {
                        ("EXT_TYPE", ContainerScope::Extension)
                    } else {
                        ("TYPE_DECL", ContainerScope::Struct)
                    };

                self.push_record_header(header_tag);
                push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                self.out.push('\n');

                if let Some(body_node) = body {
                    self.depth += 1;
                    let saved_cond = self.cond_stack.len();
                    self.walk_children(body_node, inner_scope);
                    self.cond_stack.truncate(saved_cond);
                    self.depth -= 1;
                }
                self.push_record_header("TYPE_END");
                self.out.push('\n');
            }
            "protocol_declaration" => {
                let mods = inspect_decl_modifiers(node, self.source);
                if mods.has_abi_erased_attr || mods.has_unknown_attached_macro_attr {
                    self.push_record_header("DECL");
                    push_canonical_tokens(node, self.source, &mut self.out);
                    self.out.push('\n');
                    return;
                }
                let body = node.child_by_field_name("body");
                let skip_ids: Vec<usize> = body.into_iter().map(|b| b.id()).collect();
                self.push_record_header("PROTOCOL_TYPE");
                push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                self.out.push('\n');
                if let Some(body_node) = body {
                    self.depth += 1;
                    let saved_cond = self.cond_stack.len();
                    self.walk_children(body_node, ContainerScope::Protocol);
                    self.cond_stack.truncate(saved_cond);
                    self.depth -= 1;
                }
                self.push_record_header("TYPE_END");
                self.out.push('\n');
            }
            "enum_entry" => {
                let tag = if scope == ContainerScope::ObjcEnum {
                    "OBJC_ENUM_CASE"
                } else {
                    "ENUM_CASE"
                };
                self.push_record_header(tag);
                push_canonical_tokens(node, self.source, &mut self.out);
                self.out.push('\n');
            }
            "function_declaration" | "protocol_function_declaration" | "init_declaration" => {
                let mods = inspect_decl_modifiers(node, self.source);
                if mods.has_abi_erased_attr || mods.has_unknown_attached_macro_attr {
                    self.push_record_header("DECL");
                    push_canonical_tokens(node, self.source, &mut self.out);
                    self.out.push('\n');
                    return;
                }
                let body = node.child_by_field_name("body");
                let skip_ids: Vec<usize> = body.into_iter().map(|b| b.id()).collect();
                let is_vtable_member =
                    scope == ContainerScope::NonFinalClass && !mods.has_final && !mods.has_static;
                if is_vtable_member {
                    self.push_record_header("VTABLE_MEMBER");
                    push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                    self.out.push('\n');
                } else if kind == "init_declaration"
                    || kind == "protocol_function_declaration"
                    || scope == ContainerScope::Protocol
                {
                    // Any user-declared `init` (including `private init`) inside a struct/class/enum
                    // alters or suppresses Swift's synthesized memberwise initializer, and `ABIRoot`
                    // omits `private`/`fileprivate` initializers. Record header only so body edits
                    // still prune cleanly.
                    let tag = if kind == "protocol_function_declaration"
                        || scope == ContainerScope::Protocol
                    {
                        "PROTO_MEMBER"
                    } else {
                        "INIT_DECL"
                    };
                    self.push_record_header(tag);
                    push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                    self.out.push('\n');
                } else {
                    self.scan_magic_defaults(node, &skip_ids);
                }
            }
            "subscript_declaration" => {
                let mods = inspect_decl_modifiers(node, self.source);
                if mods.has_abi_erased_attr || mods.has_unknown_attached_macro_attr {
                    self.push_record_header("DECL");
                    push_canonical_tokens(node, self.source, &mut self.out);
                    self.out.push('\n');
                    return;
                }
                let mut computed_block = None;
                let mut skip_ids = Vec::new();
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "computed_property" {
                        computed_block = Some(child);
                        skip_ids.push(child.id());
                    }
                }
                let is_vtable_member =
                    scope == ContainerScope::NonFinalClass && !mods.has_final && !mods.has_static;
                if is_vtable_member {
                    self.push_record_header("VTABLE_MEMBER");
                    push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                    self.out.push('\n');
                } else if scope == ContainerScope::Protocol {
                    self.push_record_header("PROTO_MEMBER");
                    push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                    self.out.push('\n');
                } else {
                    self.scan_magic_defaults(node, &skip_ids);
                }
                if let Some(block) = computed_block {
                    self.walk_accessor_block(
                        block,
                        is_vtable_member || scope == ContainerScope::Protocol,
                    );
                }
            }
            "protocol_property_declaration" => {
                self.push_record_header("PROTO_VAR");
                push_canonical_tokens(node, self.source, &mut self.out);
                self.out.push('\n');
            }
            "property_declaration" => {
                let mods = inspect_decl_modifiers(node, self.source);
                if mods.has_abi_erased_attr || mods.has_unknown_attached_macro_attr {
                    self.push_record_header("DECL");
                    push_canonical_tokens(node, self.source, &mut self.out);
                    self.out.push('\n');
                    return;
                }
                let prop = classify_property_decl(node, self.source);
                let is_vtable_var = scope == ContainerScope::NonFinalClass
                    && prop.is_var
                    && !mods.has_final
                    && !mods.has_static;
                let concrete_explicit_type = prop.pattern_count <= 1
                    && prop
                        .type_ann_node
                        .is_some_and(|ta| type_node_is_concrete_for_init_skip(ta, self.source));
                if is_vtable_var || prop.is_stored || scope == ContainerScope::Protocol {
                    let mut skip_ids = Vec::new();
                    if let Some(b) = prop.computed_block
                        && prop.block_kind != Some(ComputedBlockKind::UnknownOrDirective)
                    {
                        skip_ids.push(b.id());
                    }
                    if let Some(b) = prop.willset_block {
                        skip_ids.push(b.id());
                    }
                    // For single-binding stored properties whose type annotation is unambiguously
                    // concrete (non-generic scalar or fully parameterized generic with no `_`/`some`),
                    // with no property-wrapper attributes and no magic default (`#file`/`#line`/etc.),
                    // skip ONLY the RHS expression while retaining the `=` token so:
                    // - value-only edits (`var x: Int = 1` -> `= 999`) still prune cleanly,
                    // - adding/removing a default (`var x: Int` <-> `var x: Int = 1`) invalidates
                    //   synthesized memberwise `init` callers,
                    // - type-inferred (`@State private var flag = false`), unparameterized generic
                    //   (`private var o: Optional = 1` -> `= "x"`), placeholder (`Array<_>`), and
                    //   property-wrapped properties hash their full initializer tokens!
                    let can_skip_init_rhs = concrete_explicit_type
                        && !mods.has_any_attribute
                        && prop
                            .init_value
                            .is_some_and(|v| !node_contains_magic_default_ident(v, self.source));
                    if can_skip_init_rhs && let Some(v) = prop.init_value {
                        skip_ids.push(v.id());
                    }
                    let tag = if is_vtable_var {
                        "VTABLE_VAR"
                    } else if scope == ContainerScope::Protocol {
                        "PROTO_VAR"
                    } else {
                        "STORED_VAR"
                    };
                    self.push_record_header(tag);
                    push_canonical_tokens_excluding(node, self.source, &skip_ids, &mut self.out);
                    self.out.push('\n');
                }
                if let Some(block) = prop.computed_block
                    && prop.block_kind != Some(ComputedBlockKind::UnknownOrDirective)
                {
                    let emit_skeleton = (is_vtable_var && prop.init_value.is_none())
                        || prop.is_stored
                        || scope == ContainerScope::Protocol;
                    self.walk_accessor_block(block, emit_skeleton);
                }
                if let Some(block) = prop.willset_block {
                    self.walk_accessor_block(block, true);
                }
            }
            // Never descend into non-`@inlinable` function/closure bodies.
            "function_body" | "lambda_literal" | "deinit_declaration" => {}
            _ => {
                self.walk_children(node, scope);
            }
        }
    }
}

/// Returns `true` when every `ERROR` node in `root` (and zero `MISSING` nodes) is solely a
/// bodyless `@_silgen_name`/`@_extern` FFI function declaration (valid Swift syntax that
/// `tree-sitter-swift`'s `class_body` rule does not yet accept without `{ ... }`).
fn is_only_bodyless_ffi_decl_error(node: Node<'_>, source: &str) -> bool {
    if node.is_missing() {
        return false;
    }
    if node.kind() == "ERROR" {
        let raw = &source[node.byte_range()];
        if raw.contains('{') || raw.contains('}') {
            return false;
        }
        let mut saw_ffi_attr = false;
        let mut saw_func_kw = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.is_missing() || child.kind() == "ERROR" {
                return false;
            }
            if matches!(child.kind(), "modifiers" | "attribute") {
                let text = &source[child.byte_range()];
                if text.contains("@_silgen_name") || text.contains("@_extern") {
                    saw_ffi_attr = true;
                }
            }
            if source[child.byte_range()].trim() == "func" {
                saw_func_kw = true;
            }
        }
        return saw_ffi_attr && saw_func_kw;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() && !is_only_bodyless_ffi_decl_error(child, source) {
            return false;
        }
    }
    true
}

impl<'a> AbiSurfaceExtractor<'a> {
    fn visit_bodyless_ffi_error(&mut self, node: Node<'_>) {
        self.push_record_header("DECL");
        push_canonical_tokens(node, self.source, &mut self.out);
        self.out.push('\n');
    }
}

/// Extract a canonical, comment- and whitespace-insensitive Swift ABI-erased source surface using
/// the real `tree-sitter-swift` CST.
///
/// Fails closed (`None`) whenever the source exceeds [`MAX_SWIFT_CST_BYTES`] or contains any
/// `tree-sitter-swift` syntax error (`tree.root_node().has_error()`).
///
/// Captures every declaration class whose semantics are omitted from Swift's `-emit-abi-descriptor`
/// `ABIRoot`:
/// - non-`final` `class`/`actor` ordered member signature skeletons (`func`, `init`, `var`,
///   `subscript`, including `private`/`fileprivate`/`internal`) while skipping `{ ... }` bodies,
/// - `@objc enum` raw-value cases,
/// - `@inlinable`, `@_transparent`, `@_alwaysEmitIntoClient`, `@_spi`, `@_effects`, `@_specialize`,
///   `@inline`, `@_cdecl`, `@_silgen_name`, `@_extern`, `@_exported` declarations (full body),
/// - `typealias`, `operator`, `precedencegroup`, `macro` declarations,
/// - `#file`/`#fileID`/`#filePath`/`#function`/`#line`/`#column`/`#dsohandle`/`#isolation`
///   caller-evaluated default-argument expressions (including tuples and string interpolations).
pub fn extract_swift_abi_surface_cst(source: &str) -> Option<String> {
    let tree = parse_swift_cst(source).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut extractor = AbiSurfaceExtractor::new(source);
    extractor.walk_children(root, ContainerScope::TopLevel);
    Some(extractor.out)
}

/// Companion to [`extract_swift_abi_surface_cst`] for sources that have already compiled under
/// `swift-frontend`: delegates directly to [`extract_swift_abi_surface_cst`] first, and only when
/// every CST error node is a bodyless `@_silgen_name`/`@_extern` FFI function declaration inside a
/// type body captures those declarations verbatim while still failing closed on all other errors.
pub fn extract_swift_abi_surface_cst_compiled(source: &str) -> Option<String> {
    if let Some(strict) = extract_swift_abi_surface_cst(source) {
        return Some(strict);
    }
    let tree = parse_swift_cst(source).ok()?;
    let root = tree.root_node();
    if !is_only_bodyless_ffi_decl_error(root, source) {
        return None;
    }
    let mut extractor = AbiSurfaceExtractor::new(source);
    extractor.walk_children(root, ContainerScope::TopLevel);
    Some(extractor.out)
}

/// Advance past a balanced Swift `\( ... )` / `\#( ... )` string interpolation expression starting
/// at `expr_start` (immediately after the opening `(`), skipping nested `"..."` / `#"..."#` strings
/// as well as `//` line comments and nested `/* ... */` block comments so `)` inside inner quotes
/// or comments can never desynchronize parenthesis depth. Returns `(close_idx, closed_cleanly)`.
pub fn find_swift_interpolation_close(bytes: &[u8], expr_start: usize) -> (usize, bool) {
    let mut pdepth = 1usize;
    let mut k = expr_start;
    while k < bytes.len() && pdepth > 0 {
        if k + 1 < bytes.len() && bytes[k] == b'/' && bytes[k + 1] == b'/' {
            k += 2;
            while k < bytes.len() && bytes[k] != b'\n' {
                k += 1;
            }
            continue;
        }
        if k + 1 < bytes.len() && bytes[k] == b'/' && bytes[k + 1] == b'*' {
            k += 2;
            let mut cdepth = 1usize;
            while k + 1 < bytes.len() && cdepth > 0 {
                if bytes[k] == b'/' && bytes[k + 1] == b'*' {
                    cdepth += 1;
                    k += 2;
                } else if bytes[k] == b'*' && bytes[k + 1] == b'/' {
                    cdepth -= 1;
                    k += 2;
                } else {
                    k += 1;
                }
            }
            if cdepth > 0 {
                return (bytes.len(), false);
            }
            continue;
        }
        if (bytes[k] == b'"' || bytes[k] == b'#')
            && let Some((after_inner, inner_closed)) = skip_swift_string_at(bytes, k)
        {
            if !inner_closed {
                return (bytes.len(), false);
            }
            k = after_inner;
            continue;
        }
        match bytes[k] {
            b'(' => pdepth += 1,
            b')' => pdepth -= 1,
            _ => {}
        }
        k += 1;
    }
    (k, pdepth == 0)
}

/// Skip a Swift string literal (`"..."`, `"""..."""`, `#"..."#`, `#"""..."""#`) starting at `start`
/// (which points at either `#` before `"` or `"` itself), returning `Some((end_idx, closed_cleanly))`
/// or `None` if `start` does not begin a string literal.
pub fn skip_swift_string_at(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut hashes = 0usize;
    let mut idx = start;
    while idx < bytes.len() && bytes[idx] == b'#' {
        hashes += 1;
        idx += 1;
    }
    if idx >= bytes.len() || bytes[idx] != b'"' {
        return None;
    }
    let is_multiline = idx + 2 < bytes.len() && bytes[idx + 1] == b'"' && bytes[idx + 2] == b'"';
    idx += if is_multiline { 3 } else { 1 };

    let matches_hashes = |b: &[u8], pos: usize, n: usize| -> bool {
        pos + n <= b.len() && b[pos..pos + n].iter().all(|&c| c == b'#')
    };

    while idx < bytes.len() {
        if bytes[idx] == b'\\' && matches_hashes(bytes, idx + 1, hashes) {
            let esc_pos = idx + 1 + hashes;
            if esc_pos < bytes.len() && bytes[esc_pos] == b'(' {
                let (after_interp, closed) = find_swift_interpolation_close(bytes, esc_pos + 1);
                if !closed {
                    return Some((bytes.len(), false));
                }
                idx = after_interp;
                continue;
            }
            if esc_pos >= bytes.len() {
                return Some((bytes.len(), false));
            }
            idx = (esc_pos + 1).min(bytes.len());
            continue;
        }
        if !is_multiline && (bytes[idx] == b'\n' || bytes[idx] == b'\r') {
            return Some((idx, false));
        }
        if is_multiline {
            if idx + 3 <= bytes.len()
                && bytes[idx] == b'"'
                && bytes[idx + 1] == b'"'
                && bytes[idx + 2] == b'"'
                && matches_hashes(bytes, idx + 3, hashes)
            {
                return Some((idx + 3 + hashes, true));
            }
        } else if bytes[idx] == b'"' && matches_hashes(bytes, idx + 1, hashes) {
            return Some((idx + 1 + hashes, true));
        }
        idx += 1;
    }
    Some((bytes.len(), false))
}

/// Strip Swift `//` line comments and nested `/* ... */` block comments while preserving string
/// literals (including raw `#"..."#`, multiline `"""..."""`, and `\#(...)` interpolations) and
/// newlines.
pub fn strip_swift_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'#')
            && let Some((end, _)) = skip_swift_string_at(bytes, i)
        {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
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
                    }
                    i += 1;
                }
            }
            out.push(' ');
            if depth > 0 {
                break;
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strip both Swift comments (`//`, nested `/* ... */`) and string literal contents (replacing
/// each string literal with spaces/newlines of matching line count) for identifier/declaration
/// scanning without false matches inside strings or comments.
pub fn strip_swift_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'#')
            && let Some((end, _)) = skip_swift_string_at(bytes, i)
        {
            for &sb in &bytes[i..end] {
                if sb == b'\n' {
                    out.push('\n');
                }
            }
            out.push(' ');
            i = end;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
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
                    }
                    i += 1;
                }
            }
            out.push(' ');
            if depth > 0 {
                break;
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
#[path = "swift_syntax_tests.rs"]
mod tests;
