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

/// Skip balanced Swift expression inside `\(` ... `)` or `\#(` ... `)`, starting immediately
/// after the opening `(`. Supports arbitrarily nested parentheses, comments, raw strings, and
/// nested string literals with further interpolations.
pub(crate) fn skip_swift_interpolation_expr(bytes: &[u8], start_after_open_paren: usize) -> usize {
    let len = bytes.len();
    let mut depth = 1usize;
    let mut i = start_after_open_paren;
    while i < len && depth > 0 {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i = skip_nested_block_comment(bytes, i);
            continue;
        }
        if bytes[i] == b'#'
            && let Some(next_i) = try_skip_raw_string(bytes, i)
        {
            i = next_i;
            continue;
        }
        if bytes[i] == b'"' {
            i = skip_swift_string_literal(bytes, i);
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            depth -= 1;
            i += 1;
            if depth == 0 {
                return i;
            }
            continue;
        }
        i += 1;
    }
    i
}

pub(crate) fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut hashes = 0usize;
    let mut i = start;
    while i < len && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if hashes == 0 || i >= len || bytes[i] != b'"' {
        return None;
    }
    let is_multiline = i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"';
    i += if is_multiline { 3 } else { 1 };

    while i < len {
        // Raw string escape / interpolation: `\` followed by `hashes` `#` chars
        if bytes[i] == b'\\'
            && i + hashes < len
            && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
        {
            if bytes.get(i + 1 + hashes) == Some(&b'(') {
                i = skip_swift_interpolation_expr(bytes, i + 2 + hashes);
                continue;
            }
            i = (i + 2 + hashes).min(len);
            continue;
        }

        if is_multiline {
            if i + 2 + hashes < len
                && bytes[i] == b'"'
                && bytes[i + 1] == b'"'
                && bytes[i + 2] == b'"'
                && bytes[i + 3..i + 3 + hashes].iter().all(|&b| b == b'#')
            {
                return Some(i + 3 + hashes);
            }
        } else if bytes[i] == b'"'
            && i + hashes < len
            && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
        {
            return Some(i + 1 + hashes);
        } else if !is_multiline && bytes[i] == b'\n' {
            return Some(i + 1);
        }
        i += 1;
    }
    Some(len)
}

pub(crate) fn skip_swift_string_literal(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    if start + 2 < len && bytes[start + 1] == b'"' && bytes[start + 2] == b'"' {
        let mut i = start + 3;
        while i < len {
            if bytes[i] == b'\\' {
                if bytes.get(i + 1) == Some(&b'(') {
                    i = skip_swift_interpolation_expr(bytes, i + 2);
                    continue;
                }
                i = (i + 2).min(len);
                continue;
            }
            if i + 2 < len && bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                return i + 3;
            }
            i += 1;
        }
        return len;
    }

    let mut i = start + 1;
    while i < len {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'(') {
                i = skip_swift_interpolation_expr(bytes, i + 2);
                continue;
            }
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    len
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
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    #[test]
    fn parses_all_five_swiftui_modifiers_and_ignores_comments_and_strings() {
        let src = r##"import SwiftUI
// .padding(999) ignored in line comment
/* outer /* .cornerRadius(888) */ .opacity(0.11) */
struct HeroCard: View {
    let sample = ".padding(777) .frame(width: 1, height: 1)"
    let raw = #".opacity(0.22)"#
    var body: some View {
        VStack {
            Text("Checkout 🚀")
                .font(.system(size: 18, weight: .semibold))
                .padding(.horizontal, 20)
                .cornerRadius(14)
                .opacity(0.92)
                .frame(width: 320, height: 52)
        }
    }
}
"##;
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 5, "mods={mods:#?}");

        assert_eq!(mods[0].kind, ModifierKind::Font);
        assert_eq!(mods[0].numeric_value, Some(18.0));
        assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".semibold"));
        assert_eq!(&src[mods[0].byte_start..mods[0].byte_end], mods[0].raw_text);

        assert_eq!(mods[1].kind, ModifierKind::Padding);
        assert_eq!(mods[1].numeric_value, Some(20.0));
        assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".horizontal"));

        assert_eq!(mods[2].kind, ModifierKind::CornerRadius);
        assert_eq!(mods[2].numeric_value, Some(14.0));

        assert_eq!(mods[3].kind, ModifierKind::Opacity);
        assert_eq!(mods[3].numeric_value, Some(0.92));

        assert_eq!(mods[4].kind, ModifierKind::Frame);
        assert_eq!(mods[4].numeric_value, Some(320.0));
        assert_eq!(mods[4].secondary_value, Some(52.0));
    }

    #[test]
    fn exact_byte_span_rewrite_preserves_surrounding_swift_source_verbatim() {
        let src = "struct Card: View {\n    var body: some View {\n        Text(\"Pay\")\n            .padding(.horizontal, 16) // keep comment\n            .cornerRadius(12)\n            .opacity(0.85)\n    }\n}\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 3);

        let (step1, updated_pad) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                byte_start: Some(mods[0].byte_start),
                byte_end: Some(mods[0].byte_end),
                numeric_value: Some(28.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(step1.contains(".padding(.horizontal, 28) // keep comment"));
        assert_eq!(updated_pad.numeric_value, Some(28.0));

        let mods2 = parse_swiftui_modifiers(&step1);
        let (step2, _) = rewrite_swiftui_modifier(
            &step1,
            &ModifierRewriteRequest {
                index: Some(2),
                numeric_value: Some(0.65),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(step2.contains(".opacity(0.65)"));
        assert_eq!(mods2.len(), 3);
    }

    #[test]
    fn rejects_invalid_byte_spans_and_injection_tokens() {
        let src = "Text(\"Hi\").font(.body)\n";
        assert!(rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                byte_start: Some(2),
                byte_end: Some(8),
                numeric_value: Some(14.0),
                ..Default::default()
            }
        )
        .is_err());

        assert!(rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                index: Some(0),
                edge_or_preset: Some(".title); evil() //".to_string()),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn parses_bare_padding_and_single_edge_padding_defaults() {
        let src = "VStack { Text(\"A\").padding().padding(.vertical) }\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0].numeric_value, Some(16.0));
        assert_eq!(mods[0].edge_or_preset, None);
        assert_eq!(mods[1].numeric_value, Some(16.0));
        assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".vertical"));
    }

    #[test]
    fn parses_named_font_presets_headline_title_and_caption() {
        let src = "VStack { Text(\"H\").font(.headline); Text(\"C\").font(.caption) }\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0].numeric_value, None);
        assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".headline"));
        assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".caption"));
    }

    #[test]
    fn parses_single_dimension_frame_and_min_max_bounds_with_alignment() {
        let src = "Text(\"X\").frame(minWidth: 44, minHeight: 48, alignment: .leading)\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].numeric_value, Some(44.0));
        assert_eq!(mods[0].secondary_value, Some(48.0));
        assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".leading"));
    }

    #[test]
    fn rewrites_padding_preserving_or_replacing_edge_argument() {
        let src = "Text(\"A\").padding(.top, 8)\n";
        let (out1, _) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(24.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(out1, "Text(\"A\").padding(.top, 24)\n");

        let (out2, _) = rewrite_swiftui_modifier(
            &out1,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(12.0),
                edge_or_preset: Some(".all".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(out2, "Text(\"A\").padding(12)\n");
    }

    #[test]
    fn rewrites_font_between_named_preset_and_system_size_with_weight() {
        let src = "Text(\"Title\").font(.headline)\n";
        let (sized, _) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(22.0),
                edge_or_preset: Some(".bold".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            sized,
            "Text(\"Title\").font(.system(size: 22, weight: .bold))\n"
        );

        let (preset, _) = rewrite_swiftui_modifier(
            &sized,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: None,
                edge_or_preset: Some(".title2".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(preset, "Text(\"Title\").font(.title2)\n");
    }

    #[test]
    fn rewrites_frame_width_height_and_alignment_cleanly() {
        let src = "RoundedRectangle(cornerRadius: 8).frame(width: 100, height: 40)\n";
        let (out, _) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(260.0),
                secondary_value: Some(56.0),
                edge_or_preset: Some(".center".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            out,
            "RoundedRectangle(cornerRadius: 8).frame(width: 260, height: 56, alignment: .center)\n"
        );
    }

    #[test]
    fn rewrites_opacity_clamped_to_unit_interval_and_corner_radius() {
        let src = "Box().opacity(0.5).cornerRadius(10)\n";
        let (s1, _) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(1.5),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s1, "Box().opacity(1).cornerRadius(10)\n");

        let (s2, _) = rewrite_swiftui_modifier(
            &s1,
            &ModifierRewriteRequest {
                index: Some(1),
                numeric_value: Some(18.5),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s2, "Box().opacity(1).cornerRadius(18.5)\n");
    }

    #[test]
    fn refuses_to_rewrite_expression_arguments_and_reports_the_reason() {
        let src = "Text(\"A\")\n    .padding(compact ? 8 : Theme.gap)\n    .font(.custom(\"Inter\", size: 14))\n    .frame(width: cardWidth, height: 40)\n    .opacity(isOn ? 1 : 0.4)\n    .padding(.top, 8)\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 5);
        for m in &mods[..4] {
            assert!(!m.rewritable, "{} must not be rewritable", m.raw_text);
            assert!(m
                .rewrite_blocker
                .as_deref()
                .unwrap()
                .contains("not a single literal"));
        }
        assert!(mods[4].rewritable);

        for (idx, req) in [
            (
                0,
                ModifierRewriteRequest {
                    index: Some(0),
                    numeric_value: Some(20.0),
                    ..Default::default()
                },
            ),
            (
                1,
                ModifierRewriteRequest {
                    index: Some(1),
                    numeric_value: Some(20.0),
                    ..Default::default()
                },
            ),
            (
                2,
                ModifierRewriteRequest {
                    index: Some(2),
                    numeric_value: Some(120.0),
                    ..Default::default()
                },
            ),
            (
                3,
                ModifierRewriteRequest {
                    index: Some(3),
                    numeric_value: Some(0.5),
                    ..Default::default()
                },
            ),
        ] {
            let err = rewrite_swiftui_modifier(src, &req).expect_err("expression must be refused");
            let msg = format!("{err:#}");
            assert!(msg.contains("cannot rewrite modifier"), "#{idx}: {msg}");
            assert!(msg.contains(&mods[idx].raw_text), "#{idx}: {msg}");
        }

        // Literal arguments still rewrite precisely.
        let (out, _) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                index: Some(4),
                numeric_value: Some(12.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(out.contains(".padding(.top, 12)"));
        assert!(out.contains(".padding(compact ? 8 : Theme.gap)"));
        assert!(out.contains(".font(.custom(\"Inter\", size: 14))"));
    }

    #[test]
    fn ignores_range_operators_and_floating_point_literals() {
        let src = "let r = 0...10\nlet x = 3.14\n";
        assert!(parse_swiftui_modifiers(src).is_empty());
    }

    #[test]
    fn handles_multiline_modifier_chains_with_inline_comments() {
        let src = "Text(\"Hi\")\n    .padding(\n        /* inline */ 18\n    )\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].line, 2);
        assert_eq!(mods[0].numeric_value, Some(18.0));
        assert!(mods[0].rewritable);
    }

    #[test]
    fn handles_multiline_system_font_and_frame_modifiers_with_nested_interpolations() {
        let src = r###"struct DetailCard: View {
    let note = #"raw \#("nested \(")") .padding(999)") tail"#
    var body: some View {
        Text("Count: \("(\(1 + 2)) .opacity(0.1)")")
            .font(
                .system(
                    size: 20, // title size
                    weight: .semibold
                )
            )
            .frame(
                width: 240, /* fixed width */
                height: 64,
                alignment: .leading
            )
    }
}
"###;
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 2, "mods={mods:#?}");
        assert_eq!(mods[0].kind, ModifierKind::Font);
        assert_eq!(mods[0].numeric_value, Some(20.0));
        assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".semibold"));
        assert!(mods[0].rewritable);

        assert_eq!(mods[1].kind, ModifierKind::Frame);
        assert_eq!(mods[1].numeric_value, Some(240.0));
        assert_eq!(mods[1].secondary_value, Some(64.0));
        assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".leading"));
        assert!(mods[1].rewritable);

        let (rewritten, updated) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                byte_start: Some(mods[1].byte_start),
                byte_end: Some(mods[1].byte_end),
                numeric_value: Some(300.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(updated.numeric_value, Some(300.0));
        assert_eq!(updated.secondary_value, Some(64.0));
        assert!(rewritten.contains(".frame(width: 300, height: 64, alignment: .leading)"));
        assert!(rewritten.contains(r##"raw \#("nested \(")") .padding(999)") tail"##));
    }

    #[test]
    fn accurate_one_based_line_and_column_tracking_across_multibyte_utf8() {
        let src = "// 日本語コメント 🚀\nText(\"🎯\").padding(12)\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].line, 2);
        assert_eq!(&src[mods[0].byte_start..mods[0].byte_end], ".padding(12)");
    }

    #[test]
    fn nested_string_interpolations_never_desync_modifier_lexer_or_byte_spans() {
        let src = r###"struct GreetingView: View {
    let raw = #"badge \#(fmt(".opacity(0.11)", fallback: "none")) end"#
    var body: some View {
        Text("Hello \(user.name ?? "Guest .padding(999) \(nested("deep .cornerRadius(77)"))")!")
            .padding(.horizontal, 18)
            .cornerRadius(12)
    }
}
"###;
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 2, "expected only real modifiers, got {mods:#?}");
        assert_eq!(mods[0].kind, ModifierKind::Padding);
        assert_eq!(mods[0].numeric_value, Some(18.0));
        assert_eq!(
            &src[mods[0].byte_start..mods[0].byte_end],
            ".padding(.horizontal, 18)"
        );
        assert_eq!(mods[1].kind, ModifierKind::CornerRadius);
        assert_eq!(mods[1].numeric_value, Some(12.0));

        let (rewritten, _) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                byte_start: Some(mods[0].byte_start),
                byte_end: Some(mods[0].byte_end),
                numeric_value: Some(24.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rewritten.contains(".padding(.horizontal, 24)"));
        assert!(rewritten.contains(r#""Guest .padding(999) \(nested("deep .cornerRadius(77)"))""#));
    }

    #[test]
    fn frame_rewriter_preserves_flexible_bounds_max_width_infinity_and_min_height() {
        let src = "Button(\"Continue\") {}\n    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)\n";
        let mods = parse_swiftui_modifiers(src);
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].numeric_value, None);
        assert_eq!(mods[0].secondary_value, Some(44.0));
        assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".leading"));

        let (updated, mod_after) = rewrite_swiftui_modifier(
            src,
            &ModifierRewriteRequest {
                byte_start: Some(mods[0].byte_start),
                byte_end: Some(mods[0].byte_end),
                secondary_value: Some(56.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            updated,
            "Button(\"Continue\") {}\n    .frame(maxWidth: .infinity, minHeight: 56, alignment: .leading)\n"
        );
        assert_eq!(mod_after.secondary_value, Some(56.0));
        assert_eq!(mod_after.edge_or_preset.as_deref(), Some(".leading"));

        // Adding a width slider value on a flexible `.frame(maxWidth: .infinity, ...)` inserts `minWidth:` in SwiftUI order!
        let (with_min_w, _) = rewrite_swiftui_modifier(
            &updated,
            &ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(120.0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            with_min_w,
            "Button(\"Continue\") {}\n    .frame(minWidth: 120, maxWidth: .infinity, minHeight: 56, alignment: .leading)\n"
        );
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_modifier_parser_and_rewriter_roundtrip_and_utf8_safety(
            pad in 0u16..200u16,
            rad in 0u16..80u16,
            op_pct in 0u8..=100u8,
            w in 44u16..500u16,
            h in 44u16..500u16,
            arbitrary_noise in ".{0,256}",
        ) {
            // Never panics on arbitrary Unicode/comment/quote soup
            let _ = parse_swiftui_modifiers(&arbitrary_noise);

            let opacity = f64::from(op_pct) / 100.0;
            let swift = format!(
                "VStack {{\n    // {noise}\n    Text(\"Hello\")\n        .padding({pad})\n        .cornerRadius({rad})\n        .opacity({opacity:.2})\n        .frame(width: {w}, height: {h})\n}}\n",
                noise = arbitrary_noise.replace('\n', " "),
            );
            let parsed = parse_swiftui_modifiers(&swift);
            prop_assert_eq!(parsed.len(), 4);
            for m in &parsed {
                prop_assert_eq!(&swift[m.byte_start..m.byte_end], m.raw_text.as_str());
            }

            let new_pad = f64::from((pad + 8) % 120);
            let (rewritten, mod_after) = rewrite_swiftui_modifier(
                &swift,
                &ModifierRewriteRequest {
                    byte_start: Some(parsed[0].byte_start),
                    byte_end: Some(parsed[0].byte_end),
                    numeric_value: Some(new_pad),
                    ..Default::default()
                },
            ).unwrap();
            prop_assert_eq!(mod_after.numeric_value, Some(new_pad));
            prop_assert_eq!(parse_swiftui_modifiers(&rewritten).len(), 4);
        }
    }
}
