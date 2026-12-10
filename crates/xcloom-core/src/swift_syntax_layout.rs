//! Fail-closed `tree-sitter-swift` CST branch-safety and pre-compile declaration skeleton
//! extractor shared by `xcloom-branches` and `xcloom-canvas`.
//!
//! Compiler-backed Mach-O reflection metadata verification (`hot_layout_binary`) remains the
//! authoritative ABI gate before loading any hot-patch `.dylib`.

use super::{
    classify_computed_property_block, classify_property_decl, extract_attribute_name,
    inspect_decl_modifiers, is_comment_kind, is_string_text_kind, parse_swift_cst,
    push_canonical_tokens, push_canonical_tokens_excluding, strip_backticks,
    type_node_is_concrete_for_init_skip, ComputedBlockKind,
};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use tree_sitter::Node;

/// Maximum CST nesting depth accepted before failing closed. Real deeply nested SwiftUI views
/// (e.g. 20 nested containers with 10 chained modifiers each) reach CST depths of ~500-700 in
/// `tree-sitter-swift`, while pathological DoS inputs (5,000+ nested parentheses) fail closed
/// well before risking stack overflow.
const MAX_CST_DEPTH: usize = 2048;

/// Pre-compile Swift safety surface extracted from a single `tree-sitter-swift` CST parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftBranchSafetySurface {
    /// Canonical declaration tokens outside non-inlinable function, initializer, accessor,
    /// observer, and closure bodies.
    pub declaration_skeleton: String,
    /// Normalized bodies of `some` opaque-result declarations and nominal types declared inside
    /// function, accessor, observer, or closure bodies.
    pub body_sensitive_fragments: Vec<String>,
    /// Per-type ABI declaration skeletons (`struct`/`class`/`actor`/`enum`/`protocol`), keyed by
    /// qualified type name (`Outer.Inner`).
    pub type_layout_skeletons: BTreeMap<String, Vec<String>>,
    /// `true` when the file declares a Widget / LiveActivity extension entry point
    /// (`WidgetBundle`, or `@main` + `ActivityConfiguration`) outside comments and string literals.
    pub has_appex_entry_point: bool,
}

/// Qualified type names present in both `old` and `new` whose per-type skeletons differ.
pub fn changed_swift_type_skeletons(
    old: &BTreeMap<String, Vec<String>>,
    new: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    new.iter()
        .filter(|&(ty, sigs)| old.contains_key(ty) && old.get(ty) != Some(sigs))
        .map(|(ty, _)| ty.clone())
        .collect()
}

/// Iterative CST depth check run before any recursive walk so pathological inputs (such as
/// thousands of nested parentheses) fail closed with `Err` instead of overflowing the call stack.
fn check_cst_max_depth(root: Node<'_>, max_depth: usize) -> Result<()> {
    let mut stack: Vec<(Node<'_>, usize)> = vec![(root, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            bail!("Swift CST nesting depth exceeded limit ({max_depth})");
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push((ch, depth + 1));
        }
    }
    Ok(())
}

/// Fail-closed CST extraction of declaration skeleton, opaque/local body fragments, and per-type
/// skeletons. Rejects CST parse errors, excessive nesting depth, unbalanced `#if`/`#endif`, and
/// inputs `> MAX_SWIFT_CST_BYTES`.
pub fn extract_swift_branch_safety_surface(source: &str) -> Result<SwiftBranchSafetySurface> {
    let tree = parse_swift_cst(source)?;
    let root = tree.root_node();
    if root.has_error() {
        bail!("Swift CST parse error (unbalanced delimiters or invalid syntax)");
    }
    check_cst_max_depth(root, MAX_CST_DEPTH)?;
    let mut b = SurfaceBuilder::new(source);
    b.visit(root, ContainerCtx::TopLevel, false)?;
    if !b.cond_stack.is_empty() {
        bail!("unclosed #if directive ({} remaining)", b.cond_stack.len());
    }
    Ok(SwiftBranchSafetySurface {
        declaration_skeleton: b.declaration_skeleton,
        body_sensitive_fragments: b.body_sensitive_fragments,
        type_layout_skeletons: b.type_layout_skeletons,
        has_appex_entry_point: b.appex_flags[0] || (b.appex_flags[1] && b.appex_flags[2]),
    })
}

/// Fail-closed CST check for Widget / LiveActivity extension entry points (`WidgetBundle`, or
/// `@main` + `ActivityConfiguration`) outside comments and string literals.
pub fn swift_source_has_appex_entry_point(source: &str) -> Result<bool> {
    let tree = parse_swift_cst(source)?;
    let root = tree.root_node();
    if root.has_error() {
        bail!("Swift CST parse error while checking app extension entry points");
    }
    check_cst_max_depth(root, MAX_CST_DEPTH)?;
    let mut stack = vec![root];
    let mut f = [false; 3];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if is_comment_kind(k) || is_string_text_kind(k) {
            continue;
        }
        if k == "attribute" && extract_attribute_name(n, source).as_deref() == Some("@main") {
            f[1] = true;
        } else if matches!(k, "simple_identifier" | "type_identifier") {
            match strip_backticks(&source[n.byte_range()]) {
                "WidgetBundle" => f[0] = true,
                "ActivityConfiguration" => f[2] = true,
                _ => {}
            }
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    Ok(f[0] || (f[1] && f[2]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerCtx {
    TopLevel,
    Extension,
    StructOrFinalClass,
    NonFinalClass,
    Enum,
    Protocol,
}

struct SurfaceBuilder<'a> {
    source: &'a str,
    declaration_skeleton: String,
    body_sensitive_fragments: Vec<String>,
    type_layout_skeletons: BTreeMap<String, Vec<String>>,
    scope: Vec<String>,
    cond_stack: Vec<String>,
    appex_flags: [bool; 3],
}

impl<'a> SurfaceBuilder<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            declaration_skeleton: String::with_capacity(source.len() / 2),
            body_sensitive_fragments: Vec::new(),
            type_layout_skeletons: BTreeMap::new(),
            scope: Vec::new(),
            cond_stack: Vec::new(),
            appex_flags: [false; 3],
        }
    }

    fn observe_appex_node(&mut self, node: Node<'_>) {
        let k = node.kind();
        if is_comment_kind(k) || is_string_text_kind(k) {
            return;
        }
        if k == "attribute" && extract_attribute_name(node, self.source).as_deref() == Some("@main")
        {
            self.appex_flags[1] = true;
        } else if matches!(k, "simple_identifier" | "type_identifier") {
            match strip_backticks(&self.source[node.byte_range()]) {
                "WidgetBundle" => self.appex_flags[0] = true,
                "ActivityConfiguration" => self.appex_flags[2] = true,
                _ => {}
            }
        }
    }

    fn check_directive(&mut self, node: Node<'_>) -> Result<()> {
        let d = canonical_text(node, self.source, &[]);
        if d.starts_with("#if") {
            self.cond_stack.push(d);
        } else if d.starts_with("#elseif") || d.starts_with("#else") {
            let Some(last) = self.cond_stack.last_mut() else {
                bail!("unbalanced conditional compilation directive '{d}'");
            };
            last.push('|');
            last.push_str(&d);
        } else if d.starts_with("#endif") && self.cond_stack.pop().is_none() {
            bail!("unbalanced #endif directive");
        }
        Ok(())
    }

    fn push_type_sig(&mut self, sig: String) {
        if sig.is_empty() || self.scope.is_empty() {
            return;
        }
        let entry = if self.cond_stack.is_empty() {
            sig
        } else {
            format!("[{}] {sig}", self.cond_stack.join(";"))
        };
        self.type_layout_skeletons
            .entry(self.scope.join("."))
            .or_default()
            .push(entry);
    }

    fn visit(&mut self, node: Node<'_>, ctx: ContainerCtx, preserve_closures: bool) -> Result<()> {
        let kind = node.kind();
        if is_comment_kind(kind) {
            return Ok(());
        }
        self.observe_appex_node(node);
        if kind == "directive" {
            self.check_directive(node)?;
        }
        let in_proto = ctx == ContainerCtx::Protocol;
        if !in_proto
            && matches!(
                kind,
                "property_declaration" | "function_declaration" | "subscript_declaration"
            )
            && has_opaque_result_type(node, self.source)
            && decl_has_body_or_init(node)
        {
            self.body_sensitive_fragments.push(format!(
                "opaque body: {}",
                canonical_text(node, self.source, &[])
            ));
        }
        if matches!(kind, "class_declaration" | "protocol_declaration") {
            return self.visit_type_decl(node, ctx);
        }
        self.record_member_sig(node, ctx);

        if matches!(
            kind,
            "function_declaration"
                | "init_declaration"
                | "subscript_declaration"
                | "property_declaration"
                | "deinit_declaration"
        ) && inspect_decl_modifiers(node, self.source).preserves_body()
        {
            push_canonical_tokens(node, self.source, &mut self.declaration_skeleton);
            return self.scan_body_internals(node, false);
        }
        match kind {
            "function_body" => {
                self.declaration_skeleton.push_str(" { }");
                return self.scan_body_internals(node, true);
            }
            "lambda_literal" => {
                if preserve_closures {
                    push_canonical_tokens(node, self.source, &mut self.declaration_skeleton);
                } else {
                    self.declaration_skeleton.push_str(" { }");
                }
                return self.scan_body_internals(node, true);
            }
            "property_declaration" if !in_proto => {
                let prop = classify_property_decl(node, self.source);
                let concrete_single = prop.pattern_count <= 1
                    && prop
                        .type_ann_node
                        .is_some_and(|ta| type_node_is_concrete_for_init_skip(ta, self.source));
                let keep = !concrete_single || has_opaque_result_type(node, self.source);
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    let ch_keep =
                        keep && !matches!(ch.kind(), "computed_property" | "willset_didset_block");
                    self.visit(ch, ctx, ch_keep)?;
                }
                return Ok(());
            }
            "computed_property" | "willset_didset_block" if !in_proto => {
                if kind == "computed_property"
                    && classify_computed_property_block(node, self.source)
                        == ComputedBlockKind::UnknownOrDirective
                {
                    push_canonical_tokens(node, self.source, &mut self.declaration_skeleton);
                    return self.scan_body_internals(node, true);
                }
                self.declaration_skeleton.push_str(" {");
                self.emit_accessor_block(node)?;
                self.declaration_skeleton.push_str(" }");
                return Ok(());
            }
            _ => {}
        }
        if node.child_count() == 0 {
            push_canonical_tokens(node, self.source, &mut self.declaration_skeleton);
            return Ok(());
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            self.visit(ch, ctx, preserve_closures)?;
        }
        Ok(())
    }

    fn visit_type_decl(&mut self, node: Node<'_>, parent_ctx: ContainerCtx) -> Result<()> {
        let src = self.source;
        let mods = inspect_decl_modifiers(node, src);
        let body = node.child_by_field_name("body");
        let name = extract_type_name(node, src);
        let is_proto = node.kind() == "protocol_declaration";
        let decl_kind = node
            .child_by_field_name("declaration_kind")
            .map(|k| src[k.byte_range()].trim())
            .unwrap_or("");
        let inner_ctx = match (is_proto, decl_kind) {
            (true, _) => ContainerCtx::Protocol,
            (false, "extension") => ContainerCtx::Extension,
            (false, "enum") => ContainerCtx::Enum,
            (false, "class") if !mods.has_final => ContainerCtx::NonFinalClass,
            (false, "struct" | "class" | "actor") => ContainerCtx::StructOrFinalClass,
            _ => parent_ctx,
        };
        if let Some(ref ty) = name {
            self.scope.push(ty.clone());
            let skip: Vec<usize> = body.into_iter().map(|b| b.id()).collect();
            if is_proto {
                self.push_type_sig(format!("protocol {}", canonical_text(node, src, &skip)));
            } else if inner_ctx != ContainerCtx::Extension {
                // Record the complete nominal type header (decl kind, `final`, `indirect`,
                // superclass/raw-value/conformances, generic params/where clause, `@objc`,
                // `@objcMembers`, `@Observable`, `@Model`, `@frozen`, etc.).
                self.push_type_sig(format!("type-header {}", canonical_text(node, src, &skip)));
                if mods.preserves_body() {
                    self.push_type_sig(format!("type-full {}", canonical_text(node, src, &[])));
                }
            }
        }
        let res = if mods.preserves_body() {
            push_canonical_tokens(node, src, &mut self.declaration_skeleton);
            self.scan_body_internals(node, false)
        } else {
            let mut c = node.walk();
            let mut r = Ok(());
            for ch in node.children(&mut c) {
                let child_ctx = if Some(ch.id()) == body.map(|b| b.id()) {
                    inner_ctx
                } else {
                    parent_ctx
                };
                if let Err(e) = self.visit(ch, child_ctx, false) {
                    r = Err(e);
                    break;
                }
            }
            r
        };
        if name.is_some() {
            self.scope.pop();
        }
        res
    }

    fn record_member_sig(&mut self, m: Node<'_>, ctx: ContainerCtx) {
        let src = self.source;
        match ctx {
            ContainerCtx::Protocol
                if matches!(
                    m.kind(),
                    "protocol_function_declaration"
                        | "protocol_property_declaration"
                        | "function_declaration"
                        | "property_declaration"
                        | "subscript_declaration"
                        | "associatedtype_declaration"
                        | "init_declaration"
                ) =>
            {
                self.push_type_sig(format!("witness {}", canonical_text(m, src, &[])));
            }
            ContainerCtx::Enum if m.kind() == "enum_entry" => {
                self.push_type_sig(canonical_text(m, src, &[]));
            }
            ContainerCtx::StructOrFinalClass | ContainerCtx::NonFinalClass | ContainerCtx::Enum
                if m.kind() == "property_declaration" =>
            {
                let pm = inspect_decl_modifiers(m, src);
                let prop = classify_property_decl(m, src);
                if !pm.has_static && !pm.has_class && prop.is_stored {
                    self.push_type_sig(format_stored_property_sig(m, src, &pm, &prop));
                } else if ctx == ContainerCtx::NonFinalClass
                    && prop.is_var
                    && !pm.has_final
                    && !pm.has_static
                {
                    let mut skip = Vec::new();
                    if !pm.preserves_body()
                        && let Some(cb) = prop.computed_block
                        && prop.block_kind != Some(ComputedBlockKind::UnknownOrDirective)
                    {
                        skip.push(cb.id());
                    }
                    let acc_sig = prop
                        .computed_block
                        .filter(|_| {
                            !pm.preserves_body()
                                && prop.block_kind != Some(ComputedBlockKind::UnknownOrDirective)
                        })
                        .map(|cb| accessor_kinds_signature(cb, src))
                        .unwrap_or_default();
                    self.push_type_sig(format!(
                        "vtable {} {acc_sig}",
                        canonical_text(m, src, &skip)
                    ));
                }
            }
            ContainerCtx::NonFinalClass
                if matches!(
                    m.kind(),
                    "function_declaration" | "subscript_declaration" | "init_declaration"
                ) =>
            {
                let fm = inspect_decl_modifiers(m, src);
                if fm.has_final
                    || fm.has_static
                    || (m.kind() == "init_declaration" && fm.has_convenience && !fm.has_required)
                {
                    return;
                }
                if m.kind() == "subscript_declaration" {
                    let mut mc = m.walk();
                    let computed_block = m
                        .children(&mut mc)
                        .find(|ch| ch.kind() == "computed_property");
                    let block_kind =
                        computed_block.map(|cb| classify_computed_property_block(cb, src));
                    if !fm.preserves_body()
                        && let Some(cb) = computed_block
                        && block_kind != Some(ComputedBlockKind::UnknownOrDirective)
                    {
                        self.push_type_sig(format!(
                            "vtable {} {}",
                            canonical_text(m, src, &[cb.id()]),
                            accessor_kinds_signature(cb, src)
                        ));
                    } else {
                        self.push_type_sig(format!("vtable {}", canonical_text(m, src, &[])));
                    }
                    return;
                }
                let skip: Vec<usize> = if fm.preserves_body() {
                    Vec::new()
                } else {
                    let mut mc = m.walk();
                    m.children(&mut mc)
                        .filter(|ch| matches!(ch.kind(), "function_body" | "computed_property"))
                        .map(|ch| ch.id())
                        .collect()
                };
                self.push_type_sig(format!("vtable {}", canonical_text(m, src, &skip)));
            }
            _ => {}
        }
    }

    fn scan_body_internals(&mut self, node: Node<'_>, in_body: bool) -> Result<()> {
        let kind = node.kind();
        if is_comment_kind(kind) || is_string_text_kind(kind) {
            return Ok(());
        }
        self.observe_appex_node(node);
        if kind == "directive" {
            return self.check_directive(node);
        }
        if in_body && matches!(kind, "class_declaration" | "protocol_declaration") {
            self.body_sensitive_fragments.push(format!(
                "local type: {}",
                canonical_text(node, self.source, &[])
            ));
        }
        let next = in_body
            || matches!(
                kind,
                "function_body" | "computed_property" | "willset_didset_block" | "lambda_literal"
            );
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            self.scan_body_internals(ch, next)?;
        }
        Ok(())
    }

    fn emit_accessor_block(&mut self, block: Node<'_>) -> Result<()> {
        let mut c = block.walk();
        for ch in block.children(&mut c) {
            match ch.kind() {
                "willset_didset_block" => self.emit_accessor_block(ch)?,
                "computed_getter" | "computed_setter" | "computed_modify" | "willset_clause"
                | "didset_clause" => {
                    if inspect_decl_modifiers(ch, self.source).preserves_body() {
                        push_canonical_tokens(ch, self.source, &mut self.declaration_skeleton);
                        self.scan_body_internals(ch, true)?;
                        continue;
                    }
                    let mut ac = ch.walk();
                    for sub in ch.children(&mut ac) {
                        if matches!(sub.kind(), "statements" | "function_body") {
                            self.scan_body_internals(sub, true)?;
                        } else if !is_comment_kind(sub.kind())
                            && !matches!(self.source[sub.byte_range()].trim(), "{" | "}")
                        {
                            push_canonical_tokens(sub, self.source, &mut self.declaration_skeleton);
                        }
                    }
                    self.declaration_skeleton.push_str(" { }");
                }
                _ => self.scan_body_internals(ch, true)?,
            }
        }
        Ok(())
    }
}

fn canonical_text(node: Node<'_>, source: &str, skip_ids: &[usize]) -> String {
    let mut out = String::new();
    push_canonical_tokens_excluding(node, source, skip_ids, &mut out);
    out.trim().to_string()
}

fn extract_type_name(node: Node<'_>, source: &str) -> Option<String> {
    let n = node.child_by_field_name("name").or_else(|| {
        let mut c = node.walk();
        node.children(&mut c).find(|ch| {
            matches!(
                ch.kind(),
                "type_identifier" | "user_type" | "simple_identifier"
            )
        })
    })?;
    let txt = canonical_text(n, source, &[]).replace(' ', "");
    (!txt.is_empty()).then_some(txt)
}

fn accessor_kinds_signature(block: Node<'_>, source: &str) -> String {
    let mut parts = Vec::new();
    let mut c = block.walk();
    for ch in block.children(&mut c) {
        if matches!(
            ch.kind(),
            "computed_getter" | "computed_setter" | "computed_modify"
        ) {
            let mut ac = ch.walk();
            let mut header = String::new();
            for sub in ch.children(&mut ac) {
                if !matches!(sub.kind(), "statements" | "function_body")
                    && !is_comment_kind(sub.kind())
                    && !matches!(source[sub.byte_range()].trim(), "{" | "}")
                {
                    push_canonical_tokens(sub, source, &mut header);
                }
            }
            parts.push(header.trim().to_string());
        }
    }
    if parts.is_empty() {
        "{ get }".into()
    } else {
        format!("{{ {} }}", parts.join(" "))
    }
}

fn string_literal_has_interpolation(node: Node<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if matches!(
            cur.kind(),
            "interpolated_expression" | "raw_str_interpolation"
        ) {
            return true;
        }
        let mut c = cur.walk();
        for ch in cur.children(&mut c) {
            stack.push(ch);
        }
    }
    false
}

/// Classify a plain scalar literal initializer (`0`, `0xFF`, `-1`, `1.5`, `true`, `"Hello"` without
/// interpolation) by its Swift literal kind so everyday SwiftUI value edits (`@State var count = 0`
/// -> `= 5`, `var title = "Hello"` -> `= "World"`) keep identical layout skeletons while type swaps
/// (`0` -> `"0"`, `0` -> `1.5`) still fail closed.
fn plain_scalar_literal_kind(node: Node<'_>, source: &str) -> Option<&'static str> {
    match node.kind() {
        "integer_literal" | "hex_literal" | "oct_literal" | "bin_literal" => Some("<int-literal>"),
        "real_literal" => Some("<real-literal>"),
        "boolean_literal" => Some("<bool-literal>"),
        "line_string_literal" | "multi_line_string_literal" | "raw_string_literal" => {
            (!string_literal_has_interpolation(node)).then_some("<string-literal>")
        }
        "prefix_expression" => {
            let mut c = node.walk();
            let mut children = node
                .children(&mut c)
                .filter(|ch| !is_comment_kind(ch.kind()));
            let op = children.next()?;
            let val = children.next()?;
            if children.next().is_some() || !matches!(source[op.byte_range()].trim(), "+" | "-") {
                return None;
            }
            match val.kind() {
                "integer_literal" | "hex_literal" | "oct_literal" | "bin_literal" => {
                    Some("<int-literal>")
                }
                "real_literal" => Some("<real-literal>"),
                _ => None,
            }
        }
        _ => None,
    }
}

fn format_stored_property_sig(
    node: Node<'_>,
    source: &str,
    pm: &super::DeclModifierInfo,
    prop: &super::PropertyDeclInfo<'_>,
) -> String {
    if pm.preserves_body() {
        return canonical_text(node, source, &[]);
    }
    let mut skip_blocks = Vec::new();
    if let Some(cb) = prop.computed_block
        && prop.block_kind != Some(ComputedBlockKind::UnknownOrDirective)
    {
        skip_blocks.push(cb.id());
    }
    skip_blocks.extend(prop.willset_block.map(|w| w.id()));

    let mut c = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut c).collect();
    let mut out = String::new();
    let mut cur_concrete = false;
    let mut skip_next_rhs = false;
    let mut literal_next_rhs = false;
    for ch in children {
        if skip_blocks.contains(&ch.id()) || is_comment_kind(ch.kind()) {
            continue;
        }
        if skip_next_rhs {
            skip_next_rhs = false;
            continue;
        }
        if literal_next_rhs {
            literal_next_rhs = false;
            if let Some(lit_tag) = plain_scalar_literal_kind(ch, source) {
                out.push(' ');
                out.push_str(lit_tag);
            } else {
                push_canonical_tokens(ch, source, &mut out);
            }
            continue;
        }
        match ch.kind() {
            "pattern" => {
                let mut pc = ch.walk();
                cur_concrete = ch.children(&mut pc).any(|s| {
                    s.kind() == "type_annotation" && type_node_is_concrete_for_init_skip(s, source)
                });
                push_canonical_tokens(ch, source, &mut out);
            }
            "type_annotation" => {
                cur_concrete = type_node_is_concrete_for_init_skip(ch, source);
                push_canonical_tokens(ch, source, &mut out);
            }
            _ if source[ch.byte_range()].trim() == "," => {
                cur_concrete = false;
                push_canonical_tokens(ch, source, &mut out);
            }
            _ if source[ch.byte_range()].trim() == "=" => {
                if cur_concrete {
                    skip_next_rhs = true;
                } else {
                    push_canonical_tokens(ch, source, &mut out);
                    literal_next_rhs = true;
                }
            }
            _ => push_canonical_tokens(ch, source, &mut out),
        }
    }
    out.trim().to_string()
}

fn decl_has_body_or_init(node: Node<'_>) -> bool {
    let mut c = node.walk();
    node.children(&mut c).enumerate().any(|(idx, ch)| {
        matches!(ch.kind(), "function_body" | "computed_property")
            || node.field_name_for_child(idx as u32) == Some("value")
    })
}

fn contains_some_keyword(node: Node<'_>, source: &str) -> bool {
    if is_comment_kind(node.kind()) {
        return false;
    }
    if node.kind() == "opaque_type"
        || (node.child_count() == 0 && source[node.byte_range()].trim() == "some")
    {
        return true;
    }
    let mut c = node.walk();
    node.children(&mut c)
        .any(|ch| contains_some_keyword(ch, source))
}

fn has_opaque_result_type(node: Node<'_>, source: &str) -> bool {
    let mut c = node.walk();
    if node.kind() == "property_declaration" {
        return node.children(&mut c).any(|ch| match ch.kind() {
            "type_annotation" => contains_some_keyword(ch, source),
            "pattern" => {
                let mut pc = ch.walk();
                ch.children(&mut pc)
                    .any(|s| s.kind() == "type_annotation" && contains_some_keyword(s, source))
            }
            _ => false,
        });
    }
    let mut past_arrow = false;
    for (idx, ch) in node.children(&mut c).enumerate() {
        if matches!(ch.kind(), "function_body" | "computed_property") {
            break;
        }
        if node.field_name_for_child(idx as u32) == Some("return_type") {
            return contains_some_keyword(ch, source);
        }
        if source[ch.byte_range()].trim() == "->" {
            past_arrow = true;
        } else if past_arrow
            && !matches!(ch.kind(), "parameter" | "function_value_parameters")
            && contains_some_keyword(ch, source)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "swift_syntax_layout_tests.rs"]
mod tests;
