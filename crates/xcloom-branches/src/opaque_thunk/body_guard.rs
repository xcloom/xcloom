//! Body-level Swift changes that the declaration skeleton cannot see but that still change
//! memory layout or type identity, so they rule out an in-process switch:
//!
//! - the body of any declaration whose signature contains an opaque `some` type: the body
//!   decides the hidden underlying type, and baseline callers keep using the old type's size
//!   and witness tables;
//! - nominal types declared inside a function, accessor or closure body: the skeleton strips
//!   bodies, so a stored-property change in such a local type is otherwise invisible.
//!
//! Each fragment is the normalized token text of one such region. The classifier compares the
//! fragment lists of the base and branch file; any difference is a cold-switch reason.

use super::swift_layout::{find_decl_open_brace, is_swift_container_decl, swift_tok_text};
use super::{find_matching_brace, lex_swift, validate_balanced_delimiters, Token, TokenKind};
use anyhow::Result;

/// Normalized opaque-result bodies and body-local type declarations, in source order.
pub(super) fn extract_swift_body_sensitive_fragments(source: &str) -> Result<Vec<String>> {
    let tokens = lex_swift(source)?;
    validate_balanced_delimiters(&tokens)?;
    let mut out = Vec::new();
    walk(source, &tokens, 0, tokens.len(), false, &mut out);
    Ok(out)
}

fn join_tokens(src: &str, tokens: &[Token]) -> String {
    tokens
        .iter()
        .map(|t| swift_tok_text(src, t))
        .collect::<Vec<_>>()
        .join(" ")
}

fn walk(
    src: &str,
    tokens: &[Token],
    start: usize,
    end: usize,
    in_body: bool,
    out: &mut Vec<String>,
) {
    let mut i = start;
    while i < end {
        let preceded_by_dot = i > start && matches!(tokens[i - 1].kind, TokenKind::Dot);
        if let (false, TokenKind::Ident(kw)) = (preceded_by_dot, &tokens[i].kind) {
            match kw.as_str() {
                "struct" | "class" | "actor" | "enum" | "protocol" | "extension"
                    if kw == "extension" || is_swift_container_decl(tokens, i, end) =>
                {
                    if let Some(close) = container_close(tokens, i, end) {
                        let open = find_decl_open_brace(tokens, i + 1, end).unwrap_or(i);
                        if in_body {
                            out.push(format!(
                                "local type: {}",
                                join_tokens(src, &tokens[i..=close])
                            ));
                        } else {
                            walk(src, tokens, open + 1, close, false, out);
                        }
                        i = close + 1;
                        continue;
                    }
                }
                "var" | "func" | "subscript" => {
                    if let Some((open, close)) = opaque_result_body(tokens, i, end) {
                        out.push(format!(
                            "opaque body: {} => {}",
                            join_tokens(src, &tokens[i..open]),
                            join_tokens(src, &tokens[open..=close])
                        ));
                        i = close + 1;
                        continue;
                    }
                }
                _ => {}
            }
        }
        if matches!(tokens[i].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(tokens, i).filter(|c| *c < end)
        {
            walk(src, tokens, i + 1, close, true, out);
            i = close + 1;
            continue;
        }
        i += 1;
    }
}

fn container_close(tokens: &[Token], kw_idx: usize, end: usize) -> Option<usize> {
    let open = find_decl_open_brace(tokens, kw_idx + 1, end)?;
    find_matching_brace(tokens, open).filter(|c| *c < end)
}

/// For a `var` / `func` / `subscript` keyword, return the body braces when the signature before
/// the body contains the `some` keyword. Stops at `=`, `;`, the end of the scope, or the start of
/// the next declaration, so stored properties and protocol requirements never match.
fn opaque_result_body(tokens: &[Token], kw_idx: usize, end: usize) -> Option<(usize, usize)> {
    let mut saw_some = false;
    let mut j = kw_idx + 1;
    while j < end {
        let tok = &tokens[j];
        match &tok.kind {
            TokenKind::LBrace => {
                if !saw_some {
                    return None;
                }
                let close = find_matching_brace(tokens, j).filter(|c| *c < end)?;
                return Some((j, close));
            }
            TokenKind::Eq | TokenKind::Semicolon | TokenKind::RBrace => return None,
            TokenKind::LParen | TokenKind::LBracket => {
                let (open_kind, close_kind) = if matches!(tok.kind, TokenKind::LParen) {
                    (TokenKind::LParen, TokenKind::RParen)
                } else {
                    (TokenKind::LBracket, TokenKind::RBracket)
                };
                let close = super::find_matching_delim(tokens, j, &open_kind, &close_kind)?;
                saw_some |= tokens[j..close]
                    .iter()
                    .any(|t| matches!(&t.kind, TokenKind::Ident(s) if s == "some"));
                j = close + 1;
                continue;
            }
            TokenKind::Ident(s) if s == "some" => saw_some = true,
            TokenKind::Ident(s) if tok.had_newline_before && starts_declaration(s) => return None,
            TokenKind::At if tok.had_newline_before => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

fn starts_declaration(ident: &str) -> bool {
    matches!(
        ident,
        "var"
            | "let"
            | "func"
            | "init"
            | "deinit"
            | "subscript"
            | "struct"
            | "class"
            | "actor"
            | "enum"
            | "protocol"
            | "extension"
            | "typealias"
            | "case"
            | "import"
            | "static"
            | "private"
            | "fileprivate"
            | "internal"
            | "public"
            | "open"
            | "package"
    )
}
