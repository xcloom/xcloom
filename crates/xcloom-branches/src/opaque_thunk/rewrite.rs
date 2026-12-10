use super::{
    find_matching_brace, find_matching_delim, lex_swift, skip_attributes_and_modifiers,
    validate_balanced_braces, OpaqueBodyRewrite, Token, TokenKind,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::ops::Range;
use std::path::Path;

/// Prefix stamped on SwiftUI view `.accessibilityIdentifier` / `_XCLoomSourceTagView`
/// nodes when `.dev` source-location tagging is enabled (`"xcloom.src:<file>:<line>:<view>"`).
pub const XCLOOM_SOURCE_TAG_PREFIX: &str = "xcloom.src:";

/// Metadata for a single SwiftUI `var body: some View` declaration rewritten with `#fileID:#line` tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTagSite {
    pub view_type: String,
    pub file_id: String,
    pub line: u32,
    pub byte_range: Range<usize>,
}

/// Result of transforming SwiftUI `var body: some View` getters with both `AnyView` erasure
/// and `#fileID:#line` source-location tagging for `.dev` Circle & Voice Pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTaggedBodyRewrite {
    pub rewritten_source: String,
    pub rewritten_count: usize,
    pub rewritten_ranges: Vec<Range<usize>>,
    pub tagged_sites: Vec<SourceTagSite>,
}

/// Format a canonical `xcloom.src:<file_id>:<line>:<view_type>` tag string.
pub fn format_xcloom_source_tag(file_id: &str, line: u32, view_type: &str) -> String {
    format!("{XCLOOM_SOURCE_TAG_PREFIX}{file_id}:{line}:{view_type}")
}

/// Parse a canonical `xcloom.src:<file_id>:<line>:<view_type>` tag string into `(file_id, line, view_type)`.
pub fn parse_xcloom_source_tag(raw: &str) -> Option<(String, u32, String)> {
    let rest = raw.trim().strip_prefix(XCLOOM_SOURCE_TAG_PREFIX)?;
    let (before_view, view_type) = rest.rsplit_once(':')?;
    if view_type.is_empty() {
        return None;
    }
    let (file_id, line_str) = before_view.rsplit_once(':')?;
    if file_id.is_empty() {
        return None;
    }
    let line: u32 = line_str.parse().ok()?;
    if line == 0 {
        return None;
    }
    Some((file_id.to_string(), line, view_type.to_string()))
}

#[derive(Debug, Clone)]
struct TextEdit {
    start: usize,
    end: usize,
    /// Tie-breaker when two edits share the same `start` offset: higher `order` is applied
    /// later in reverse-sorted execution so it ends up earlier in the output text.
    order: u8,
    replacement: String,
}

/// Transform SwiftUI `var body: some View { ... }` (and `some SwiftUI.View`) computed getters
/// into fixed-size `var body: AnyView { AnyView(Group { ... }) }` thunks for `.dev` staging
/// copies so `sizeof(body)` stays invariant across arbitrary view-tree edits under `TX` rebinding.
///
/// This function operates purely on an in-memory source string and never modifies user files.
pub fn rewrite_swiftui_opaque_bodies(source: &str) -> Result<OpaqueBodyRewrite> {
    let tokens = lex_swift(source)?;
    validate_balanced_braces(&tokens)?;
    let mut edits: Vec<TextEdit> = Vec::new();
    let mut rewritten_ranges: Vec<Range<usize>> = Vec::new();

    let n = tokens.len();
    let mut i = 0usize;

    while i < n {
        let Some(matched) = match_opaque_body_at(&tokens, i)? else {
            i += 1;
            continue;
        };

        edits.push(TextEdit {
            start: matched.type_start,
            end: matched.type_end,
            order: 0,
            replacement: "AnyView".to_string(),
        });
        edits.push(TextEdit {
            start: matched.wrap_open_byte,
            end: matched.wrap_open_byte,
            order: 1,
            replacement: " AnyView(Group {".to_string(),
        });
        edits.push(TextEdit {
            start: matched.wrap_close_byte,
            end: matched.wrap_close_byte,
            order: 2,
            replacement: "}) ".to_string(),
        });
        rewritten_ranges.push(matched.type_start..tokens[matched.close_idx].end);

        // Continue scanning inside the body so nested local `View` structs are also rewritten.
        i = matched.brace_idx + 1;
    }

    if edits.is_empty() {
        return Ok(OpaqueBodyRewrite {
            rewritten_source: source.to_string(),
            rewritten_count: 0,
            rewritten_ranges,
        });
    }

    Ok(OpaqueBodyRewrite {
        rewritten_source: apply_edits(source, edits),
        rewritten_count: rewritten_ranges.len(),
        rewritten_ranges,
    })
}

/// Whether the file imports SwiftUI at the top level (`import SwiftUI`, also after attributes
/// such as `@_exported` or `@preconcurrency`).
fn imports_swiftui_at_top_level(tokens: &[Token]) -> bool {
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate() {
        match &t.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => depth = depth.saturating_sub(1),
            TokenKind::Ident(s) if depth == 0 && s == "import" => {
                if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Ident(m)) if m == "SwiftUI")
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Line-number-preserving `.dev` SwiftUI source-tag rewriter for `-vfsoverlay` builds and
/// `xcloom branch erase-opaque --source-tags`.
///
/// Wraps each `var body: some View { ... }` body inline in
/// `SwiftUI.Group { ... }.background(_xcloomSourceTagOverlay("xcloom.src:<file>:<line>:<view>"))`
/// without changing the declared `some View` return type and without inserting or removing any
/// newlines inside the user's source lines, then appends a `fileprivate func _xcloomSourceTagOverlay`
/// helper (holding local `_XCLoomSourceTagAnchorView` / `_XCLoomSourceTagRepresentable` UIKit
/// anchors) after the final newline so every user line `1..=N` keeps its exact line number,
/// Circle & Pin retains its passive UIKit frame anchor (preserving child `.accessibilityIdentifier`
/// values), and the module-wide ABI-erased CST source supplement stays byte-identical across plain
/// and `--source-tags` variants so unmodified sibling files share per-file `.o` CAS entries.
///
/// Leaves unchanged: files without `SwiftUI` or a top-level `import SwiftUI`, empty bodies, bodies
/// containing a `return` statement, protocol requirements, and bodies already tagged with
/// `xcloom.src:` or `_xcloomSourceTagOverlay` (idempotent).
pub fn rewrite_swiftui_source_tags_line_preserving(
    source: &str,
    file_id_hint: Option<&str>,
) -> Result<SourceTaggedBodyRewrite> {
    // Fast-skip files that never mention SwiftUI before invoking the Swift lexer so non-SwiftUI
    // files using Swift 5.7+ bare-slash regexes or `#if`-split braces incur zero lexer overhead.
    if !source.contains("SwiftUI") {
        return Ok(SourceTaggedBodyRewrite {
            rewritten_source: source.to_string(),
            rewritten_count: 0,
            rewritten_ranges: Vec::new(),
            tagged_sites: Vec::new(),
        });
    }
    let tokens = lex_swift(source)?;
    validate_balanced_braces(&tokens)?;
    if !imports_swiftui_at_top_level(&tokens) {
        return Ok(SourceTaggedBodyRewrite {
            rewritten_source: source.to_string(),
            rewritten_count: 0,
            rewritten_ranges: Vec::new(),
            tagged_sites: Vec::new(),
        });
    }
    let line_starts = compute_line_starts(source);
    let scopes = collect_enclosing_type_scopes(&tokens);

    let mut edits: Vec<TextEdit> = Vec::new();
    let mut rewritten_ranges: Vec<Range<usize>> = Vec::new();
    let mut tagged_sites: Vec<SourceTagSite> = Vec::new();

    let clean_hint = file_id_hint
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\n') && !s.contains('\r'));

    let n = tokens.len();
    let mut i = 0usize;
    while i < n {
        let Some(matched) = match_opaque_body_at(&tokens, i)? else {
            i += 1;
            continue;
        };
        let body_tokens = &tokens[matched.brace_idx + 1..matched.close_idx];
        if body_tokens.is_empty() || has_return_statement(body_tokens) {
            i = matched.close_idx + 1;
            continue;
        }
        let body_slice = &source[matched.wrap_open_byte..matched.wrap_close_byte];
        if body_slice.trim().is_empty()
            || body_slice.contains(XCLOOM_SOURCE_TAG_PREFIX)
            || body_slice.contains("_xcloomSourceTagOverlay")
            || body_slice.contains("XCLoomSourceTag.attach")
        {
            i = matched.brace_idx + 1;
            continue;
        }

        let var_byte = tokens[i].start;
        let line = byte_offset_to_line(&line_starts, var_byte);
        let view_type = resolve_enclosing_view_name(&scopes, var_byte);
        let escaped_view = escape_swift_string_literal(&view_type);
        let (tag_literal, recorded_file_id) = match clean_hint {
            Some(hint) => {
                let escaped_hint = escape_swift_string_literal(hint);
                (
                    format!("\"{XCLOOM_SOURCE_TAG_PREFIX}{escaped_hint}:{line}:{escaped_view}\""),
                    hint.to_string(),
                )
            }
            None => (
                format!("\"{XCLOOM_SOURCE_TAG_PREFIX}\\(#fileID):{line}:{escaped_view}\""),
                "#fileID".to_string(),
            ),
        };

        edits.push(TextEdit {
            start: matched.wrap_open_byte,
            end: matched.wrap_open_byte,
            order: 1,
            replacement: " SwiftUI.Group {".to_string(),
        });
        edits.push(TextEdit {
            start: matched.wrap_close_byte,
            end: matched.wrap_close_byte,
            order: 2,
            replacement: format!("}}.background(_xcloomSourceTagOverlay({tag_literal})) "),
        });

        let span = matched.type_start..tokens[matched.close_idx].end;
        rewritten_ranges.push(span.clone());
        tagged_sites.push(SourceTagSite {
            view_type,
            file_id: recorded_file_id,
            line,
            byte_range: span,
        });

        i = matched.brace_idx + 1;
    }

    if edits.is_empty() {
        return Ok(SourceTaggedBodyRewrite {
            rewritten_source: source.to_string(),
            rewritten_count: 0,
            rewritten_ranges,
            tagged_sites,
        });
    }

    let mut out = apply_edits(source, edits);
    if !out.contains("fileprivate func _xcloomSourceTagOverlay") {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(XCLOOM_SOURCE_TAG_SWIFT_FOOTER);
    }

    Ok(SourceTaggedBodyRewrite {
        rewritten_source: out,
        rewritten_count: rewritten_ranges.len(),
        rewritten_ranges,
        tagged_sites,
    })
}

/// Stage a `.swift` file into a separate `.dev` build staging path with `var body: some View`
/// rewritten to fixed-size `AnyView` thunks. Refuses to overwrite `src_path` in place.
pub fn stage_swift_with_opaque_body_erasure(
    src_path: &Path,
    staging_path: &Path,
) -> Result<OpaqueBodyRewrite> {
    ensure_distinct_staging_path(src_path, staging_path)?;
    let src = fs::read_to_string(src_path)
        .with_context(|| format!("reading Swift source {}", src_path.display()))?;
    let rewritten = rewrite_swiftui_opaque_bodies(&src)
        .with_context(|| format!("rewriting SwiftUI opaque bodies in {}", src_path.display()))?;
    if let Some(parent) = staging_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating staging directory {}", parent.display()))?;
    }
    fs::write(staging_path, rewritten.rewritten_source.as_bytes())
        .with_context(|| format!("writing staged Swift file {}", staging_path.display()))?;
    Ok(rewritten)
}

/// Stage a `.swift` file into a `.dev` build staging path with line-preserving
/// `#fileID:#line` `XCLoomSourceTag` metadata. Refuses to overwrite `src_path` in place.
pub fn stage_swift_with_dev_source_tags(
    src_path: &Path,
    staging_path: &Path,
    file_id_hint: Option<&str>,
) -> Result<SourceTaggedBodyRewrite> {
    ensure_distinct_staging_path(src_path, staging_path)?;
    let src = fs::read_to_string(src_path)
        .with_context(|| format!("reading Swift source {}", src_path.display()))?;
    let effective_hint = file_id_hint.or_else(|| src_path.file_name().and_then(|n| n.to_str()));
    let rewritten = rewrite_swiftui_source_tags_line_preserving(&src, effective_hint)
        .with_context(|| {
            format!(
                "rewriting SwiftUI bodies with source tags in {}",
                src_path.display()
            )
        })?;
    if let Some(parent) = staging_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating staging directory {}", parent.display()))?;
    }
    fs::write(staging_path, rewritten.rewritten_source.as_bytes()).with_context(|| {
        format!(
            "writing source-tagged staged Swift file {}",
            staging_path.display()
        )
    })?;
    Ok(rewritten)
}

/// Whether `body` holds a `return` statement. A member named `return` (`.submitLabel(.return)`)
/// or an argument label `return:` is not one.
fn has_return_statement(body: &[Token]) -> bool {
    body.iter().enumerate().any(|(k, t)| {
        matches!(&t.kind, TokenKind::Ident(s) if s == "return")
            && !(k > 0 && matches!(body[k - 1].kind, TokenKind::Dot))
            && !matches!(body.get(k + 1).map(|n| &n.kind), Some(TokenKind::Colon))
    })
}

const XCLOOM_SOURCE_TAG_SWIFT_FOOTER: &str = r#"#if canImport(SwiftUI)
// Transformed files already import SwiftUI (which transitively exports UIKit/Foundation/CoreFoundation);
// omitting bare `import SwiftUI` / `import UIKit` keeps Swift 6 `internal`/`private import` files valid.
fileprivate func _xcloomSourceTagOverlay(_ tag: Swift.String) -> some SwiftUI.View {
    #if canImport(UIKit) && !os(watchOS)
    final class _XCLoomSourceTagAnchorView: UIKit.UIView {
        override init(frame: CoreFoundation.CGRect) {
            super.init(frame: frame)
            isUserInteractionEnabled = false
            isAccessibilityElement = false
            backgroundColor = .clear
        }
        @available(*, unavailable)
        required init?(coder: Foundation.NSCoder) { nil }
        override func hitTest(_ point: CoreFoundation.CGPoint, with event: UIKit.UIEvent?) -> UIKit.UIView? { nil }
    }
    struct _XCLoomSourceTagRepresentable: SwiftUI.UIViewRepresentable {
        let tag: Swift.String
        func makeUIView(context: Context) -> _XCLoomSourceTagAnchorView {
            let view = _XCLoomSourceTagAnchorView(frame: .zero)
            view.accessibilityIdentifier = tag
            return view
        }
        func updateUIView(_ uiView: _XCLoomSourceTagAnchorView, context: Context) {
            uiView.accessibilityIdentifier = tag
        }
    }
    return _XCLoomSourceTagRepresentable(tag: tag)
    #else
    return SwiftUI.Color.clear.accessibilityIdentifier(tag)
    #endif
}
#endif
"#;

fn ensure_distinct_staging_path(src_path: &Path, staging_path: &Path) -> Result<()> {
    if src_path == staging_path {
        bail!(
            "refusing to rewrite user Swift source in place: {}",
            src_path.display()
        );
    }
    if let (Ok(src_canon), Ok(dst_canon)) =
        (fs::canonicalize(src_path), fs::canonicalize(staging_path))
        && src_canon == dst_canon
    {
        bail!(
            "refusing to rewrite user Swift source in place (same canonical path): {}",
            src_path.display()
        );
    }
    Ok(())
}

struct MatchedOpaqueBody {
    type_start: usize,
    type_end: usize,
    brace_idx: usize,
    close_idx: usize,
    wrap_open_byte: usize,
    wrap_close_byte: usize,
}

fn match_opaque_body_at(tokens: &[Token], i: usize) -> Result<Option<MatchedOpaqueBody>> {
    let n = tokens.len();
    let is_var = matches!(&tokens[i].kind, TokenKind::Ident(s) if s == "var");
    let preceded_by_dot = i > 0 && matches!(tokens[i - 1].kind, TokenKind::Dot);
    if !is_var || preceded_by_dot || i + 4 >= n {
        return Ok(None);
    }

    let is_body = matches!(&tokens[i + 1].kind, TokenKind::Ident(s) if s == "body");
    let is_colon = matches!(tokens[i + 2].kind, TokenKind::Colon);
    let is_some = matches!(&tokens[i + 3].kind, TokenKind::Ident(s) if s == "some");
    if !is_body || !is_colon || !is_some {
        return Ok(None);
    }

    let type_start = tokens[i + 3].start;
    let (type_end, brace_idx) = if matches!(&tokens[i + 4].kind, TokenKind::Ident(s) if s == "View")
    {
        (tokens[i + 4].end, i + 5)
    } else if i + 6 < n
        && matches!(&tokens[i + 4].kind, TokenKind::Ident(s) if s == "SwiftUI")
        && matches!(tokens[i + 5].kind, TokenKind::Dot)
        && matches!(&tokens[i + 6].kind, TokenKind::Ident(s) if s == "View")
    {
        (tokens[i + 6].end, i + 7)
    } else {
        return Ok(None);
    };

    if brace_idx >= n || !matches!(tokens[brace_idx].kind, TokenKind::LBrace) {
        return Ok(None);
    }

    let Some(close_idx) = find_matching_brace(tokens, brace_idx) else {
        bail!(
            "unbalanced '{{' in `var body: some View` starting at byte offset {}",
            tokens[brace_idx].start
        );
    };

    let inner = &tokens[brace_idx + 1..close_idx];
    if is_protocol_accessor_requirement(inner) {
        return Ok(None);
    }

    let (wrap_open_byte, wrap_close_byte) =
        if let Some((get_open_rel, get_close_rel)) = find_explicit_getter_block(inner) {
            let get_open = brace_idx + 1 + get_open_rel;
            let get_close = brace_idx + 1 + get_close_rel;
            (tokens[get_open].end, tokens[get_close].start)
        } else {
            (tokens[brace_idx].end, tokens[close_idx].start)
        };

    Ok(Some(MatchedOpaqueBody {
        type_start,
        type_end,
        brace_idx,
        close_idx,
        wrap_open_byte,
        wrap_close_byte,
    }))
}

fn apply_edits(source: &str, mut edits: Vec<TextEdit>) -> String {
    edits.sort_by(|a, b| b.start.cmp(&a.start).then_with(|| b.order.cmp(&a.order)));
    let mut out = source.to_string();
    for edit in edits {
        out.replace_range(edit.start..edit.end, &edit.replacement);
    }
    out
}

fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], byte_offset: usize) -> u32 {
    match line_starts.binary_search(&byte_offset) {
        Ok(idx) => (idx + 1) as u32,
        Err(ins) => ins.max(1) as u32,
    }
}

fn escape_swift_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

#[derive(Debug, Clone)]
struct TypeScopeSpan {
    name: String,
    body_start: usize,
    body_end: usize,
}

fn collect_enclosing_type_scopes(tokens: &[Token]) -> Vec<TypeScopeSpan> {
    let mut spans = Vec::new();
    collect_scopes_in_range(tokens, 0, tokens.len(), &mut spans);
    spans
}

fn collect_scopes_in_range(
    tokens: &[Token],
    start: usize,
    end: usize,
    out: &mut Vec<TypeScopeSpan>,
) {
    let mut i = start;
    while i < end {
        let preceded_by_dot = i > start && matches!(tokens[i - 1].kind, TokenKind::Dot);
        if !preceded_by_dot
            && let TokenKind::Ident(kw) = &tokens[i].kind
            && matches!(
                kw.as_str(),
                "struct" | "class" | "actor" | "enum" | "extension"
            )
            && let Some((type_name, after_name)) = parse_scope_type_name(tokens, i + 1, end)
            && let Some(open_brace) = find_type_open_brace(tokens, after_name, end)
            && let Some(close_brace) = find_matching_brace(tokens, open_brace)
        {
            out.push(TypeScopeSpan {
                name: type_name,
                body_start: tokens[open_brace].start,
                body_end: tokens[close_brace].end,
            });
            collect_scopes_in_range(tokens, open_brace + 1, close_brace, out);
            i = close_brace + 1;
            continue;
        }
        i += 1;
    }
}

fn parse_scope_type_name(tokens: &[Token], mut idx: usize, end: usize) -> Option<(String, usize)> {
    let mut parts = Vec::new();
    while idx < end {
        let TokenKind::Ident(seg) = &tokens[idx].kind else {
            break;
        };
        if parts.is_empty()
            && matches!(
                seg.as_str(),
                "func" | "var" | "let" | "subscript" | "override" | "static" | "dynamic"
            )
        {
            return None;
        }
        parts.push(seg.clone());
        idx += 1;
        if idx < end && matches!(tokens[idx].kind, TokenKind::Dot) {
            idx += 1;
        } else {
            break;
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some((parts.join("."), idx))
    }
}

fn find_type_open_brace(tokens: &[Token], mut i: usize, end: usize) -> Option<usize> {
    while i < end {
        match tokens[i].kind {
            TokenKind::LBrace => return Some(i),
            TokenKind::Semicolon | TokenKind::Eq => return None,
            TokenKind::LParen => {
                i = find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)? + 1;
            }
            TokenKind::LBracket => {
                i = find_matching_delim(tokens, i, &TokenKind::LBracket, &TokenKind::RBracket)? + 1;
            }
            TokenKind::LAngle => {
                if let Some(c) =
                    find_matching_delim(tokens, i, &TokenKind::LAngle, &TokenKind::RAngle)
                {
                    i = c + 1;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn resolve_enclosing_view_name(scopes: &[TypeScopeSpan], byte_offset: usize) -> String {
    let mut enclosing: Vec<&TypeScopeSpan> = scopes
        .iter()
        .filter(|s| byte_offset > s.body_start && byte_offset < s.body_end)
        .collect();
    enclosing.sort_by_key(|s| s.body_start);
    if enclosing.is_empty() {
        "AnonymousView".to_string()
    } else {
        enclosing
            .into_iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(".")
    }
}

fn is_protocol_accessor_requirement(inner: &[Token]) -> bool {
    if inner.is_empty() {
        return false;
    }
    let has_brace = inner.iter().any(|t| matches!(t.kind, TokenKind::LBrace));
    if has_brace {
        return false;
    }
    let mut saw_get = false;
    for tok in inner {
        match &tok.kind {
            TokenKind::Ident(s)
                if matches!(
                    s.as_str(),
                    "get" | "set" | "async" | "throws" | "mutating" | "nonmutating"
                ) =>
            {
                if s == "get" {
                    saw_get = true;
                }
            }
            TokenKind::Semicolon => {}
            _ => return false,
        }
    }
    saw_get
}

fn find_explicit_getter_block(inner: &[Token]) -> Option<(usize, usize)> {
    let mut idx = skip_attributes_and_modifiers(inner, 0);
    if !matches!(inner.get(idx).map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == "get") {
        return None;
    }
    idx += 1;
    while let Some(TokenKind::Ident(s)) = inner.get(idx).map(|t| &t.kind) {
        if matches!(s.as_str(), "async" | "throws") {
            idx += 1;
        } else {
            break;
        }
    }
    if !matches!(inner.get(idx).map(|t| &t.kind), Some(TokenKind::LBrace)) {
        return None;
    }
    let close = find_matching_brace(inner, idx)?;
    if close + 1 == inner.len() {
        Some((idx, close))
    } else {
        None
    }
}
