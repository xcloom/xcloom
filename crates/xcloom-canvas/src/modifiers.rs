use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use xcloom_core::swift_syntax::{parse_swift_cst, tree_sitter::Node};

/// Supported SwiftUI visual modifier families for bidirectional AST/byte-span inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModifierKind {
    Padding,
    CornerRadius,
    Opacity,
    Font,
    Frame,
}

impl ModifierKind {
    pub fn swift_name(&self) -> &'static str {
        match self {
            Self::Padding => "padding",
            Self::CornerRadius => "cornerRadius",
            Self::Opacity => "opacity",
            Self::Font => "font",
            Self::Frame => "frame",
        }
    }

    fn from_swift_name(name: &str) -> Option<Self> {
        match name {
            "padding" => Some(Self::Padding),
            "cornerRadius" => Some(Self::CornerRadius),
            "opacity" => Some(Self::Opacity),
            "font" => Some(Self::Font),
            "frame" => Some(Self::Frame),
            _ => None,
        }
    }
}

/// Parsed SwiftUI modifier occurrence with exact UTF-8 byte span `[byte_start..byte_end]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwiftUiModifier {
    pub index: usize,
    pub kind: ModifierKind,
    pub name: String,
    pub byte_start: usize,
    pub byte_end: usize,
    /// 1-based line number of the leading `.` token.
    pub line: usize,
    /// 1-based byte column on `line`.
    pub column: usize,
    pub raw_text: String,
    /// Primary numeric parameter (`padding` pt, `cornerRadius` pt, `opacity` 0..1, `font` size pt, or `frame` width pt).
    pub numeric_value: Option<f64>,
    /// Secondary numeric parameter (`frame` height pt).
    pub secondary_value: Option<f64>,
    /// Optional edge/preset/weight qualifier (e.g. `".horizontal"`, `".headline"`, `".semibold"`).
    pub edge_or_preset: Option<String>,
    /// `false` when an argument is an expression (`compact ? 8 : Theme.gap`, `.custom("Inter", size: 14)`,
    /// a variable, ...) that a value rewrite would silently replace; see `rewrite_blocker`.
    #[serde(default = "default_true")]
    pub rewritable: bool,
    /// Why the modifier cannot be rewritten in place (only set when `rewritable == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_blocker: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
struct CstModifierArg {
    label: Option<String>,
    value_text: String,
    raw_text: String,
    /// If the argument value is `.system(...)`, its parsed CST sub-arguments.
    system_font_args: Option<Vec<(String, String)>>,
}

fn strip_comments_from_node(node: Node<'_>, source: &str) -> String {
    let base = node.start_byte();
    let end = node.end_byte();
    let mut comment_ranges: Vec<(usize, usize)> = Vec::new();
    fn collect_comments(n: Node<'_>, out: &mut Vec<(usize, usize)>) {
        if matches!(n.kind(), "comment" | "multiline_comment") {
            out.push((n.start_byte(), n.end_byte()));
            return;
        }
        let mut cursor = n.walk();
        for ch in n.children(&mut cursor) {
            collect_comments(ch, out);
        }
    }
    collect_comments(node, &mut comment_ranges);
    if comment_ranges.is_empty() {
        return source[base..end].trim().to_string();
    }
    comment_ranges.sort_by_key(|&(s, _)| s);
    let mut out = String::with_capacity(end - base);
    let mut pos = base;
    for (cs, ce) in comment_ranges {
        if cs > pos && cs <= end {
            out.push_str(&source[pos..cs]);
        }
        if ce > pos {
            pos = ce.min(end);
        }
    }
    if pos < end {
        out.push_str(&source[pos..end]);
    }
    out.trim().to_string()
}

fn extract_system_font_call_args(
    value_node: Node<'_>,
    source: &str,
) -> Option<Vec<(String, String)>> {
    if value_node.kind() != "call_expression" {
        return None;
    }
    let mut callee_is_dot_system = false;
    let mut val_args_node = None;
    let mut cursor = value_node.walk();
    for ch in value_node.children(&mut cursor) {
        if ch.kind() == "prefix_expression" {
            let text = strip_comments_from_node(ch, source);
            if text == ".system" {
                callee_is_dot_system = true;
            }
        } else if ch.kind() == "navigation_expression" {
            let text = strip_comments_from_node(ch, source);
            if text == "Font.system" || text == ".system" {
                callee_is_dot_system = true;
            }
        } else if ch.kind() == "call_suffix" {
            let mut c2 = ch.walk();
            for sub in ch.children(&mut c2) {
                if sub.kind() == "value_arguments" {
                    val_args_node = Some(sub);
                }
            }
        }
    }
    if !callee_is_dot_system {
        return None;
    }
    let val_args = val_args_node?;
    let mut out = Vec::new();
    let mut c3 = val_args.walk();
    for arg in val_args.children(&mut c3) {
        if arg.kind() != "value_argument" {
            continue;
        }
        let label = arg
            .child_by_field_name("name")
            .map(|n| strip_comments_from_node(n, source))
            .unwrap_or_default();
        let val = arg
            .child_by_field_name("value")
            .map(|v| strip_comments_from_node(v, source))
            .unwrap_or_default();
        out.push((label, val));
    }
    Some(out)
}

fn extract_cst_value_arguments(val_args_node: Node<'_>, source: &str) -> Vec<CstModifierArg> {
    let mut out = Vec::new();
    let mut cursor = val_args_node.walk();
    for ch in val_args_node.children(&mut cursor) {
        if ch.kind() != "value_argument" {
            continue;
        }
        let label = ch
            .child_by_field_name("name")
            .map(|n| strip_comments_from_node(n, source))
            .filter(|s| !s.is_empty());
        let value_node = ch.child_by_field_name("value");
        let value_text = value_node
            .map(|v| strip_comments_from_node(v, source))
            .unwrap_or_default();
        let system_font_args = value_node.and_then(|v| extract_system_font_call_args(v, source));
        let raw_text = strip_comments_from_node(ch, source);
        out.push(CstModifierArg {
            label,
            value_text,
            raw_text,
            system_font_args,
        });
    }
    out
}

fn is_numeric_literal(raw: &str) -> bool {
    parse_leading_f64(raw).is_some()
}

fn is_member_token(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with('.') && validate_swift_member_token(t).is_ok()
}

fn is_edge_set_literal(raw: &str) -> bool {
    let t = raw.trim();
    if is_member_token(t) {
        return true;
    }
    t.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            !parts.is_empty() && parts.iter().all(|p| is_member_token(p))
        })
}

/// Reason the modifier's arguments cannot be rewritten without discarding source semantics,
/// or `None` when every argument a rewrite touches is a single literal.
fn rewrite_blocker_for(
    kind: ModifierKind,
    args: &[CstModifierArg],
    raw_args_inner: &str,
) -> Option<String> {
    let expr = |arg: &str| {
        Some(format!(
            "argument `{arg}` is an expression, not a single literal; rewriting it would discard its meaning (edit the source instead)"
        ))
    };
    let trimmed_inner = raw_args_inner.trim();
    match kind {
        ModifierKind::Padding => match args {
            [] => None,
            [one]
                if one.label.is_none()
                    && (is_numeric_literal(&one.value_text)
                        || is_edge_set_literal(&one.value_text)) =>
            {
                None
            }
            [one] => expr(&one.raw_text),
            [edge, val]
                if edge.label.is_none()
                    && val.label.is_none()
                    && is_edge_set_literal(&edge.value_text)
                    && is_numeric_literal(&val.value_text) =>
            {
                None
            }
            [edge, val] => expr(
                if edge.label.is_none() && is_edge_set_literal(&edge.value_text) {
                    &val.raw_text
                } else {
                    &edge.raw_text
                },
            ),
            _ => Some(format!(
                "unsupported `.padding({trimmed_inner})` argument list"
            )),
        },
        ModifierKind::CornerRadius | ModifierKind::Opacity => match args {
            [one] if one.label.is_none() && is_numeric_literal(&one.value_text) => None,
            [one] => expr(&one.raw_text),
            _ => Some(format!(
                "`{}({trimmed_inner})` has extra arguments a value rewrite would drop",
                kind.swift_name()
            )),
        },
        ModifierKind::Font => {
            if let [one] = args {
                if one.label.is_none() && is_member_token(&one.value_text) {
                    return None;
                }
                if let Some(ref sys_args) = one.system_font_args {
                    let ok = !sys_args.is_empty()
                        && sys_args.iter().all(|(k, v)| match k.as_str() {
                            "size" => is_numeric_literal(v),
                            "weight" => is_member_token(v),
                            _ => false,
                        })
                        && sys_args.iter().any(|(k, _)| k == "size");
                    if ok {
                        return None;
                    }
                }
                return expr(&one.raw_text);
            }
            expr(trimmed_inner)
        }
        ModifierKind::Frame => {
            for arg in args {
                let Some(ref k) = arg.label else {
                    return expr(&arg.raw_text);
                };
                let v = arg.value_text.as_str();
                let literal = match k.as_str() {
                    "alignment" => is_member_token(v),
                    "width" | "height" | "minWidth" | "idealWidth" | "maxWidth" | "minHeight"
                    | "idealHeight" | "maxHeight" => is_numeric_literal(v) || v == ".infinity",
                    _ => false,
                };
                if !literal {
                    return expr(&arg.raw_text);
                }
            }
            None
        }
    }
}

/// Request to rewrite a single SwiftUI modifier at its exact byte span (or index).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModifierRewriteRequest {
    pub index: Option<usize>,
    pub byte_start: Option<usize>,
    pub byte_end: Option<usize>,
    pub numeric_value: Option<f64>,
    pub secondary_value: Option<f64>,
    pub edge_or_preset: Option<String>,
}

fn match_modifier_call<'a>(
    call_node: Node<'a>,
    source: &str,
) -> Option<(ModifierKind, usize, usize, Node<'a>, Option<Node<'a>>)> {
    let mut callee_node = None;
    let mut call_suffix = None;
    let mut cursor = call_node.walk();
    for ch in call_node.children(&mut cursor) {
        if matches!(ch.kind(), "comment" | "multiline_comment") {
            continue;
        }
        if ch.kind() == "call_suffix" {
            call_suffix = Some(ch);
        } else if callee_node.is_none() {
            callee_node = Some(ch);
        }
    }
    let callee = callee_node?;
    let suffix = call_suffix?;
    let mut val_args_node = None;
    let mut c2 = suffix.walk();
    for ch in suffix.children(&mut c2) {
        if ch.kind() == "value_arguments" {
            val_args_node = Some(ch);
            break;
        }
    }
    let val_args = val_args_node?;
    // Verify the argument list is a properly delimited `(...)` span.
    let val_bytes = &source.as_bytes()[val_args.start_byte()..val_args.end_byte()];
    if val_bytes.first() != Some(&b'(') || val_bytes.last() != Some(&b')') {
        return None;
    }

    match callee.kind() {
        "navigation_expression" => {
            let nav_suffix = callee.child_by_field_name("suffix")?;
            let ident_node = nav_suffix.child_by_field_name("suffix")?;
            let ident = source[ident_node.byte_range()].trim();
            let kind = ModifierKind::from_swift_name(ident)?;
            let dot_start = nav_suffix.start_byte();
            if source.as_bytes().get(dot_start) != Some(&b'.') {
                return None;
            }
            let receiver = callee.child_by_field_name("target");
            Some((kind, dot_start, val_args.end_byte(), val_args, receiver))
        }
        "prefix_expression" => {
            let ident_node = callee.child_by_field_name("target")?;
            let ident = source[ident_node.byte_range()].trim();
            let kind = ModifierKind::from_swift_name(ident)?;
            let dot_start = callee.start_byte();
            if source.as_bytes().get(dot_start) != Some(&b'.') {
                return None;
            }
            Some((kind, dot_start, val_args.end_byte(), val_args, None))
        }
        _ => None,
    }
}

fn collect_modifiers_cst(node: Node<'_>, source: &str, out: &mut Vec<SwiftUiModifier>) {
    match node.kind() {
        "comment"
        | "multiline_comment"
        | "line_string_literal"
        | "multi_line_string_literal"
        | "raw_string_literal" => return,
        "call_expression" => {
            if let Some((kind, dot_start, close_end, val_args, receiver)) =
                match_modifier_call(node, source)
            {
                // Recurse into receiver chain first (e.g. `Text("A").font(...).padding(...)`),
                // skipping our own argument list to avoid nested false matches.
                if let Some(recv) = receiver {
                    collect_modifiers_cst(recv, source, out);
                }
                let raw_slice = &source[dot_start..close_end];
                let args_inner = &source[val_args.start_byte() + 1..val_args.end_byte() - 1];
                let parsed_args = extract_cst_value_arguments(val_args, source);
                let (line, column) = byte_offset_to_line_col(source, dot_start);
                let (num1, num2, preset) = extract_modifier_params(kind, &parsed_args);
                let blocker = rewrite_blocker_for(kind, &parsed_args, args_inner);
                out.push(SwiftUiModifier {
                    index: 0,
                    kind,
                    name: kind.swift_name().to_string(),
                    byte_start: dot_start,
                    byte_end: close_end,
                    line,
                    column,
                    raw_text: raw_slice.to_string(),
                    numeric_value: num1,
                    secondary_value: num2,
                    edge_or_preset: preset,
                    rewritable: blocker.is_none(),
                    rewrite_blocker: blocker,
                });
                return;
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_modifiers_cst(ch, source, out);
    }
}

/// Parse `source` using the shared `tree-sitter-swift` CST (`xcloom_core::swift_syntax`) to
/// extract all `.padding(...)`, `.cornerRadius(...)`, `.opacity(...)`, `.font(...)`, and
/// `.frame(...)` modifier invocations along with their exact UTF-8 byte spans.
pub fn parse_swiftui_modifiers(source: &str) -> Vec<SwiftUiModifier> {
    // tree-sitter's C lexer uses 0 (`\0`) as its internal EOF sentinel, which can terminate a `//`
    // line comment early on untrusted/fuzzed input. Substituting `\0` with `' '` preserves exact
    // 1-to-1 UTF-8 byte offsets while keeping zero allocation on normal Swift sources.
    let parse_buf: std::borrow::Cow<'_, str> = if source.as_bytes().contains(&0) {
        std::borrow::Cow::Owned(source.replace('\0', " "))
    } else {
        std::borrow::Cow::Borrowed(source)
    };
    let Ok(tree) = parse_swift_cst(&parse_buf) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_modifiers_cst(tree.root_node(), source, &mut out);
    out.sort_by_key(|m| (m.byte_start, m.byte_end));
    out.dedup_by_key(|m| (m.byte_start, m.byte_end));
    for (idx, item) in out.iter_mut().enumerate() {
        item.index = idx;
    }
    out
}

/// Rewrite a single SwiftUI modifier in `source` at its exact byte span (verified against
/// `parse_swiftui_modifiers(source)`), returning `(updated_swift_source, updated_modifier)`.
pub fn rewrite_swiftui_modifier(
    source: &str,
    req: &ModifierRewriteRequest,
) -> Result<(String, SwiftUiModifier)> {
    let parsed = parse_swiftui_modifiers(source);
    if parsed.is_empty() {
        bail!("no inspectable SwiftUI modifiers found in source");
    }

    let target = if let (Some(bs), Some(be)) = (req.byte_start, req.byte_end) {
        if bs >= be
            || be > source.len()
            || !source.is_char_boundary(bs)
            || !source.is_char_boundary(be)
        {
            bail!("invalid modifier byte span [{bs}..{be}]");
        }
        parsed
            .iter()
            .find(|m| m.byte_start == bs && m.byte_end == be)
            .ok_or_else(|| {
                anyhow::anyhow!("no SwiftUI modifier found at exact byte span [{bs}..{be}]")
            })?
    } else if let Some(idx) = req.index {
        parsed.get(idx).ok_or_else(|| {
            anyhow::anyhow!("modifier index {idx} out of range (len {})", parsed.len())
        })?
    } else {
        bail!("modifier rewrite requires either (byte_start, byte_end) or index");
    };

    if let Some(reason) = target.rewrite_blocker.as_deref() {
        bail!(
            "cannot rewrite modifier `{}` at line {}: {reason}",
            target.raw_text,
            target.line
        );
    }

    let replacement = render_rewritten_modifier(target, req)?;
    let mut updated = String::with_capacity(
        source.len() - (target.byte_end - target.byte_start) + replacement.len(),
    );
    updated.push_str(&source[..target.byte_start]);
    updated.push_str(&replacement);
    updated.push_str(&source[target.byte_end..]);

    let new_end = target.byte_start + replacement.len();
    let reparsed = parse_swiftui_modifiers(&updated);
    let updated_mod = reparsed
        .into_iter()
        .find(|m| m.byte_start == target.byte_start && m.byte_end == new_end)
        .unwrap_or(SwiftUiModifier {
            index: target.index,
            kind: target.kind,
            name: target.name.clone(),
            byte_start: target.byte_start,
            byte_end: new_end,
            line: target.line,
            column: target.column,
            raw_text: replacement,
            numeric_value: req.numeric_value.or(target.numeric_value),
            secondary_value: req.secondary_value.or(target.secondary_value),
            edge_or_preset: req
                .edge_or_preset
                .clone()
                .or_else(|| target.edge_or_preset.clone()),
            rewritable: true,
            rewrite_blocker: None,
        });

    Ok((updated, updated_mod))
}

fn render_rewritten_modifier(
    current: &SwiftUiModifier,
    req: &ModifierRewriteRequest,
) -> Result<String> {
    match current.kind {
        ModifierKind::Padding => {
            let val = req
                .numeric_value
                .or(current.numeric_value)
                .unwrap_or(16.0)
                .clamp(0.0, 512.0);
            let edge = req
                .edge_or_preset
                .as_deref()
                .or(current.edge_or_preset.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != ".all");
            if let Some(ed) = edge {
                validate_swift_member_token(ed)?;
                Ok(format!(
                    ".padding({}, {})",
                    normalize_dot_prefix(ed),
                    fmt_num(val)
                ))
            } else {
                Ok(format!(".padding({})", fmt_num(val)))
            }
        }
        ModifierKind::CornerRadius => {
            let val = req
                .numeric_value
                .or(current.numeric_value)
                .unwrap_or(12.0)
                .clamp(0.0, 256.0);
            Ok(format!(".cornerRadius({})", fmt_num(val)))
        }
        ModifierKind::Opacity => {
            let val = req
                .numeric_value
                .or(current.numeric_value)
                .unwrap_or(1.0)
                .clamp(0.0, 1.0);
            Ok(format!(".opacity({})", fmt_opacity(val)))
        }
        ModifierKind::Font => {
            if let Some(preset_raw) = req
                .edge_or_preset
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // Named font style preset such as `.title`, `.headline`, `.body`, `.caption`
                if req.numeric_value.is_none() {
                    validate_swift_member_token(preset_raw)?;
                    return Ok(format!(".font({})", normalize_dot_prefix(preset_raw)));
                }
            }

            if let Some(sz) = req.numeric_value.or(current.numeric_value) {
                let clamped = sz.clamp(6.0, 200.0);
                let weight_opt = req
                    .edge_or_preset
                    .as_deref()
                    .or(current.edge_or_preset.as_deref())
                    .map(str::trim)
                    .filter(|w| {
                        matches!(
                            w.trim_start_matches('.'),
                            "ultraLight"
                                | "thin"
                                | "light"
                                | "regular"
                                | "medium"
                                | "semibold"
                                | "bold"
                                | "heavy"
                                | "black"
                        )
                    });
                if let Some(w) = weight_opt {
                    return Ok(format!(
                        ".font(.system(size: {}, weight: {}))",
                        fmt_num(clamped),
                        normalize_dot_prefix(w)
                    ));
                }
                return Ok(format!(".font(.system(size: {}))", fmt_num(clamped)));
            }

            let fallback = current.edge_or_preset.as_deref().unwrap_or(".body");
            validate_swift_member_token(fallback)?;
            Ok(format!(".font({})", normalize_dot_prefix(fallback)))
        }
        ModifierKind::Frame => render_rewritten_frame_modifier(current, req),
    }
}

fn parse_frame_labeled_args_from_raw(raw_modifier: &str) -> Vec<(String, String)> {
    let wrapped = format!("_v{raw_modifier}");
    let Ok(tree) = parse_swift_cst(&wrapped) else {
        return Vec::new();
    };
    fn find_call_args<'a>(node: Node<'a>, src: &str) -> Option<Vec<CstModifierArg>> {
        if node.kind() == "call_expression"
            && let Some((ModifierKind::Frame, _, _, val_args, _)) = match_modifier_call(node, src)
        {
            return Some(extract_cst_value_arguments(val_args, src));
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if let Some(found) = find_call_args(ch, src) {
                return Some(found);
            }
        }
        None
    }
    let Some(args) = find_call_args(tree.root_node(), &wrapped) else {
        return Vec::new();
    };
    args.into_iter()
        .filter_map(|a| {
            let k = a.label?;
            (!k.is_empty() && !a.value_text.is_empty()).then_some((k, a.value_text))
        })
        .collect()
}

fn render_rewritten_frame_modifier(
    current: &SwiftUiModifier,
    req: &ModifierRewriteRequest,
) -> Result<String> {
    const FLEX_KEYS: &[&str] = &[
        "minWidth",
        "idealWidth",
        "maxWidth",
        "minHeight",
        "idealHeight",
        "maxHeight",
    ];
    const FLEX_ORDER: &[&str] = &[
        "minWidth",
        "idealWidth",
        "maxWidth",
        "minHeight",
        "idealHeight",
        "maxHeight",
        "alignment",
    ];
    const FIXED_ORDER: &[&str] = &["width", "height", "alignment"];

    let mut entries = parse_frame_labeled_args_from_raw(&current.raw_text);
    let uses_flex_bounds = entries.iter().any(|(k, _)| FLEX_KEYS.contains(&k.as_str()));

    let upsert_arg = |entries: &mut Vec<(String, String)>, key: &str, val: String| {
        if let Some((_, existing_v)) = entries.iter_mut().find(|(k, _)| k == key) {
            *existing_v = val;
        } else {
            entries.push((key.to_string(), val));
        }
    };

    if let Some(w) = req.numeric_value {
        let w_str = fmt_num(w.clamp(0.0, 4096.0));
        if entries.iter().any(|(k, _)| k == "width") {
            upsert_arg(&mut entries, "width", w_str);
        } else if let Some(flex_w_key) =
            ["minWidth", "idealWidth", "maxWidth"]
                .into_iter()
                .find(|cand| {
                    entries
                        .iter()
                        .find(|(k, _)| k == cand)
                        .is_some_and(|(_, v)| parse_leading_f64(v).is_some())
                })
        {
            upsert_arg(&mut entries, flex_w_key, w_str);
        } else if uses_flex_bounds {
            upsert_arg(&mut entries, "minWidth", w_str);
        } else {
            upsert_arg(&mut entries, "width", w_str);
        }
    }

    if let Some(h) = req.secondary_value {
        let h_str = fmt_num(h.clamp(0.0, 4096.0));
        if entries.iter().any(|(k, _)| k == "height") {
            upsert_arg(&mut entries, "height", h_str);
        } else if let Some(flex_h_key) =
            ["minHeight", "idealHeight", "maxHeight"]
                .into_iter()
                .find(|cand| {
                    entries
                        .iter()
                        .find(|(k, _)| k == cand)
                        .is_some_and(|(_, v)| parse_leading_f64(v).is_some())
                })
        {
            upsert_arg(&mut entries, flex_h_key, h_str);
        } else if uses_flex_bounds {
            upsert_arg(&mut entries, "minHeight", h_str);
        } else {
            upsert_arg(&mut entries, "height", h_str);
        }
    }

    if let Some(align) = req
        .edge_or_preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_swift_member_token(align)?;
        upsert_arg(&mut entries, "alignment", normalize_dot_prefix(align));
    }

    let final_is_flex = entries.iter().any(|(k, _)| FLEX_KEYS.contains(&k.as_str()));
    let canonical_order = if final_is_flex {
        FLEX_ORDER
    } else {
        FIXED_ORDER
    };

    let mut ordered_parts = Vec::with_capacity(entries.len());
    for &wanted_key in canonical_order {
        if let Some((_, v)) = entries.iter().find(|(k, _)| k == wanted_key) {
            ordered_parts.push(format!("{wanted_key}: {v}"));
        }
    }
    for (k, v) in &entries {
        if !canonical_order.contains(&k.as_str()) {
            ordered_parts.push(format!("{k}: {v}"));
        }
    }

    if ordered_parts.is_empty() {
        bail!("frame modifier rewrite requires width and/or height");
    }
    Ok(format!(".frame({})", ordered_parts.join(", ")))
}

fn validate_swift_member_token(raw: &str) -> Result<()> {
    let stripped = raw.trim().trim_start_matches('.');
    if stripped.is_empty()
        || stripped.len() > 48
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("invalid Swift member token '{raw}'");
    }
    Ok(())
}

fn normalize_dot_prefix(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with('.') {
        t.to_string()
    } else {
        format!(".{t}")
    }
}

fn fmt_num(v: f64) -> String {
    if !v.is_finite() {
        return "0".to_string();
    }
    let rounded_int = v.round();
    if (v - rounded_int).abs() < 1e-6 {
        format!("{}", rounded_int as i64)
    } else {
        let s = format!("{v:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn fmt_opacity(v: f64) -> String {
    if !v.is_finite() {
        return "1".to_string();
    }
    let s = format!("{v:.2}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn extract_modifier_params(
    kind: ModifierKind,
    args: &[CstModifierArg],
) -> (Option<f64>, Option<f64>, Option<String>) {
    match kind {
        ModifierKind::Padding => match args {
            [] => (Some(16.0), None, None),
            [one] => {
                if let Some(n) = parse_leading_f64(&one.value_text) {
                    return (Some(n), None, None);
                }
                if one.value_text.starts_with('.') {
                    return (Some(16.0), None, Some(one.value_text.clone()));
                }
                (None, None, None)
            }
            [edge, val, ..] => (
                parse_leading_f64(&val.value_text),
                None,
                Some(edge.value_text.clone()),
            ),
        },
        ModifierKind::CornerRadius | ModifierKind::Opacity => {
            let val = args.first().and_then(|a| parse_leading_f64(&a.value_text));
            (val, None, None)
        }
        ModifierKind::Font => {
            let Some(first) = args.first() else {
                return (None, None, None);
            };
            if let Some(ref sys_args) = first.system_font_args {
                let mut size_val = None;
                let mut weight_val = None;
                for (k, v) in sys_args {
                    if k == "size" {
                        size_val = parse_leading_f64(v);
                    } else if k == "weight" {
                        weight_val = Some(v.clone());
                    }
                }
                return (size_val, None, weight_val);
            }
            if first.value_text.starts_with('.') {
                return (None, None, Some(first.value_text.clone()));
            }
            (parse_leading_f64(&first.value_text), None, None)
        }
        ModifierKind::Frame => {
            let mut fixed_w = None;
            let mut flex_w = None;
            let mut fixed_h = None;
            let mut flex_h = None;
            let mut align_val = None;
            for arg in args {
                let Some(ref key) = arg.label else {
                    continue;
                };
                match key.as_str() {
                    "width" => fixed_w = parse_leading_f64(&arg.value_text),
                    "minWidth" | "idealWidth" | "maxWidth" => {
                        if flex_w.is_none() {
                            flex_w = parse_leading_f64(&arg.value_text);
                        }
                    }
                    "height" => fixed_h = parse_leading_f64(&arg.value_text),
                    "minHeight" | "idealHeight" | "maxHeight" => {
                        if flex_h.is_none() {
                            flex_h = parse_leading_f64(&arg.value_text);
                        }
                    }
                    "alignment" => {
                        align_val = Some(arg.value_text.clone());
                    }
                    _ => {}
                }
            }
            (fixed_w.or(flex_w), fixed_h.or(flex_h), align_val)
        }
    }
}

fn parse_leading_f64(raw: &str) -> Option<f64> {
    let t = raw.trim();
    t.parse::<f64>().ok().filter(|v| v.is_finite())
}

pub(crate) fn skip_nested_block_comment(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start + 2;
    let mut depth = 1usize;
    while i < len && depth > 0 {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn byte_offset_to_line_col(source: &str, byte_pos: usize) -> (usize, usize) {
    let prefix = &source[..byte_pos.min(source.len())];
    let mut line = 1usize;
    let mut last_nl = 0usize;
    for (idx, b) in prefix.bytes().enumerate() {
        if b == b'\n' {
            line += 1;
            last_nl = idx + 1;
        }
    }
    (line, byte_pos.saturating_sub(last_nl) + 1)
}

#[cfg(test)]
#[path = "modifiers_tests.rs"]
mod tests;
