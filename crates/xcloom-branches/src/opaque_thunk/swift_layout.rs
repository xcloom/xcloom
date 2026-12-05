use super::{
    find_matching_brace, find_matching_delim, lex_swift, skip_attributes_and_modifiers,
    validate_balanced_delimiters, Token, TokenKind,
};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StoredMemberSig {
    wrappers: Vec<String>,
    name: String,
    layout_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NominalTypeLayout {
    kind: &'static str,
    indirect_enum: bool,
    members: Vec<StoredMemberSig>,
}

fn insert_unique_layout(
    out: &mut BTreeMap<String, NominalTypeLayout>,
    fq_name: String,
    layout: NominalTypeLayout,
) {
    if let std::collections::btree_map::Entry::Vacant(e) = out.entry(fq_name.clone()) {
        e.insert(layout);
        return;
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{fq_name}#{idx}");
        if let std::collections::btree_map::Entry::Vacant(e) = out.entry(candidate) {
            e.insert(layout);
            return;
        }
        idx += 1;
    }
}

pub(super) fn extract_swift_nominal_layouts(
    source: &str,
) -> Result<BTreeMap<String, NominalTypeLayout>> {
    let tokens = lex_swift(source)?;
    validate_balanced_delimiters(&tokens)?;
    let mut out = BTreeMap::new();
    let mut scope: Vec<String> = Vec::new();
    scan_swift_scope(&tokens, 0, tokens.len(), &mut scope, &mut out);
    Ok(out)
}

/// Extract a normalized declaration skeleton from Swift source by stripping all function,
/// initializer, deinitializer, subscript, computed-property/accessor/observer, and closure
/// bodies while keeping every declaration signature, type, stored property, attribute,
/// property wrapper, access level, static/class modifier, protocol requirement, generic
/// parameter, `where` constraint, extension header, typealias, and import.
pub(super) fn extract_swift_declaration_skeleton(source: &str) -> Result<Vec<String>> {
    let tokens = lex_swift(source)?;
    validate_balanced_delimiters(&tokens)?;
    let mut out = Vec::with_capacity(tokens.len());
    emit_swift_decl_skeleton(source, &tokens, 0, tokens.len(), &mut out)?;
    Ok(out)
}

pub(super) fn swift_tok_text<'a>(src: &'a str, tok: &Token) -> &'a str {
    &src[tok.start..tok.end]
}

pub(super) fn is_swift_container_decl(tokens: &[Token], kw_idx: usize, end: usize) -> bool {
    if kw_idx + 1 >= end {
        return false;
    }
    let TokenKind::Ident(next_ident) = &tokens[kw_idx + 1].kind else {
        return false;
    };
    !matches!(
        next_ident.as_str(),
        "func"
            | "var"
            | "let"
            | "subscript"
            | "init"
            | "deinit"
            | "override"
            | "final"
            | "public"
            | "internal"
            | "fileprivate"
            | "private"
            | "open"
            | "package"
            | "static"
            | "dynamic"
            | "lazy"
            | "weak"
            | "unowned"
            | "nonisolated"
            | "mutating"
            | "nonmutating"
    )
}

fn starts_new_swift_decl(tok: &Token) -> bool {
    match &tok.kind {
        TokenKind::At | TokenKind::Hash => true,
        TokenKind::Ident(s) => matches!(
            s.as_str(),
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
                | "associatedtype"
                | "import"
                | "case"
                | "operator"
                | "precedencegroup"
                | "public"
                | "internal"
                | "fileprivate"
                | "private"
                | "open"
                | "package"
                | "static"
                | "lazy"
                | "weak"
                | "unowned"
                | "override"
                | "final"
                | "dynamic"
                | "nonisolated"
                | "distributed"
                | "mutating"
                | "nonmutating"
                | "indirect"
                | "convenience"
                | "required"
                | "optional"
                | "prefix"
                | "infix"
                | "postfix"
                | "consuming"
                | "borrowing"
        ),
        _ => false,
    }
}

fn prev_continues_swift_clause(prev: &Token) -> bool {
    match &prev.kind {
        TokenKind::Comma | TokenKind::Colon | TokenKind::Arrow | TokenKind::Eq | TokenKind::Dot => {
            true
        }
        TokenKind::Other('&' | '+' | '-' | '*' | '/' | '|' | '?' | ':') => true,
        TokenKind::Ident(s) if matches!(s.as_str(), "where" | "as" | "is" | "try" | "await") => {
            true
        }
        _ => false,
    }
}

fn continues_callable_signature(tok: &Token) -> bool {
    match &tok.kind {
        TokenKind::Arrow | TokenKind::Comma | TokenKind::Dot | TokenKind::LBrace => true,
        TokenKind::Other('&' | '?' | '!') => true,
        TokenKind::Ident(s)
            if matches!(
                s.as_str(),
                "where" | "async" | "reasync" | "throws" | "rethrows"
            ) =>
        {
            true
        }
        _ => false,
    }
}

fn emit_swift_balanced_group_stripping_closures(
    src: &str,
    tokens: &[Token],
    open_idx: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<usize> {
    let (open_kind, close_kind) = match tokens[open_idx].kind {
        TokenKind::LParen => (TokenKind::LParen, TokenKind::RParen),
        TokenKind::LBracket => (TokenKind::LBracket, TokenKind::RBracket),
        _ => bail!(
            "expected '(' or '[' at byte offset {}",
            tokens[open_idx].start
        ),
    };
    let Some(close_idx) = find_matching_delim(tokens, open_idx, &open_kind, &close_kind) else {
        bail!(
            "unbalanced delimiter in Swift source at byte offset {}",
            tokens[open_idx].start
        );
    };
    if close_idx >= end {
        bail!(
            "delimiter crosses scope boundary in Swift source at byte offset {}",
            tokens[open_idx].start
        );
    }
    out.push(swift_tok_text(src, &tokens[open_idx]).to_string());
    let mut i = open_idx + 1;
    while i < close_idx {
        if matches!(tokens[i].kind, TokenKind::LBrace) {
            let Some(cb) = find_matching_brace(tokens, i) else {
                bail!(
                    "unbalanced '{{' in Swift source at byte offset {}",
                    tokens[i].start
                );
            };
            if cb >= close_idx {
                bail!(
                    "mismatched '{{' inside delimited group at byte offset {}",
                    tokens[i].start
                );
            }
            out.push("{".to_string());
            out.push("}".to_string());
            i = cb + 1;
            continue;
        }
        out.push(swift_tok_text(src, &tokens[i]).to_string());
        i += 1;
    }
    out.push(swift_tok_text(src, &tokens[close_idx]).to_string());
    Ok(close_idx + 1)
}

fn is_protocol_accessor_requirement_extended(inner: &[Token]) -> bool {
    if inner.is_empty() {
        return false;
    }
    if inner.iter().any(|t| matches!(t.kind, TokenKind::LBrace)) {
        return false;
    }
    let mut saw_accessor_kw = false;
    for tok in inner {
        match &tok.kind {
            TokenKind::Ident(s)
                if matches!(
                    s.as_str(),
                    "get"
                        | "set"
                        | "async"
                        | "throws"
                        | "mutating"
                        | "nonmutating"
                        | "borrowing"
                        | "consuming"
                        | "init"
                ) =>
            {
                if matches!(s.as_str(), "get" | "set" | "init") {
                    saw_accessor_kw = true;
                }
            }
            TokenKind::Semicolon => {}
            _ => return false,
        }
    }
    saw_accessor_kw
}

fn is_explicit_accessor_or_observer_block(inner: &[Token]) -> bool {
    let idx = skip_attributes_and_modifiers(inner, 0);
    let Some(TokenKind::Ident(kw)) = inner.get(idx).map(|t| &t.kind) else {
        return false;
    };
    let mut j = idx + 1;
    match kw.as_str() {
        "get" => {
            while let Some(tok) = inner.get(j) {
                match &tok.kind {
                    TokenKind::Ident(s) if matches!(s.as_str(), "async" | "throws") => {
                        j += 1;
                        if s == "throws"
                            && matches!(inner.get(j).map(|t| &t.kind), Some(TokenKind::LParen))
                        {
                            let Some(close_p) = find_matching_delim(
                                inner,
                                j,
                                &TokenKind::LParen,
                                &TokenKind::RParen,
                            ) else {
                                return false;
                            };
                            j = close_p + 1;
                        }
                    }
                    TokenKind::LBrace => return true,
                    _ => return false,
                }
            }
            false
        }
        "set" | "willSet" | "didSet" | "init" => {
            if matches!(inner.get(j).map(|t| &t.kind), Some(TokenKind::LParen)) {
                let Some(close_p) =
                    find_matching_delim(inner, j, &TokenKind::LParen, &TokenKind::RParen)
                else {
                    return false;
                };
                j = close_p + 1;
            }
            matches!(inner.get(j).map(|t| &t.kind), Some(TokenKind::LBrace))
        }
        "_read" | "_modify" | "unsafeAddress" | "unsafeMutableAddress" => {
            matches!(inner.get(j).map(|t| &t.kind), Some(TokenKind::LBrace))
        }
        _ => false,
    }
}

fn emit_swift_accessor_block(
    src: &str,
    tokens: &[Token],
    open_brace: usize,
    close_brace: usize,
    out: &mut Vec<String>,
) -> Result<()> {
    let inner = &tokens[open_brace + 1..close_brace];
    if is_protocol_accessor_requirement_extended(inner) {
        out.push("{".to_string());
        for tok in inner {
            out.push(swift_tok_text(src, tok).to_string());
        }
        out.push("}".to_string());
        return Ok(());
    }
    if is_explicit_accessor_or_observer_block(inner) {
        out.push("{".to_string());
        let mut j = 0usize;
        while j < inner.len() {
            // Emit attributes and modifiers preceding each accessor (`mutating`, `nonmutating`, etc.)
            let kw_idx = skip_attributes_and_modifiers(inner, j);
            for tok in &inner[j..kw_idx] {
                out.push(swift_tok_text(src, tok).to_string());
            }
            j = kw_idx;
            if j >= inner.len() {
                break;
            }
            if let TokenKind::Ident(kw) = &inner[j].kind
                && matches!(
                    kw.as_str(),
                    "get"
                        | "set"
                        | "willSet"
                        | "didSet"
                        | "_read"
                        | "_modify"
                        | "init"
                        | "unsafeAddress"
                        | "unsafeMutableAddress"
                )
            {
                out.push(kw.clone());
                j += 1;
                // Skip local parameter name `(newValue)` / `(oldValue)` on set/willSet/didSet/init.
                if matches!(kw.as_str(), "set" | "willSet" | "didSet" | "init")
                    && j < inner.len()
                    && matches!(inner[j].kind, TokenKind::LParen)
                    && let Some(close_p) =
                        find_matching_delim(inner, j, &TokenKind::LParen, &TokenKind::RParen)
                {
                    j = close_p + 1;
                }
                // Emit `async` / `throws` / `throws(Type)` before `{`
                while j < inner.len() && !matches!(inner[j].kind, TokenKind::LBrace) {
                    if matches!(inner[j].kind, TokenKind::Semicolon) {
                        break;
                    }
                    out.push(swift_tok_text(src, &inner[j]).to_string());
                    j += 1;
                }
                if j < inner.len() && matches!(inner[j].kind, TokenKind::LBrace) {
                    let Some(cb) = find_matching_brace(inner, j) else {
                        bail!(
                            "unbalanced '{{' in Swift accessor block at byte offset {}",
                            inner[j].start
                        );
                    };
                    out.push("{".to_string());
                    out.push("}".to_string());
                    j = cb + 1;
                    continue;
                }
                continue;
            }
            if matches!(inner[j].kind, TokenKind::LBrace) {
                let Some(cb) = find_matching_brace(inner, j) else {
                    bail!(
                        "unbalanced '{{' in Swift accessor block at byte offset {}",
                        inner[j].start
                    );
                };
                out.push("{".to_string());
                out.push("}".to_string());
                j = cb + 1;
                continue;
            }
            out.push(swift_tok_text(src, &inner[j]).to_string());
            j += 1;
        }
        out.push("}".to_string());
        return Ok(());
    }

    // Implicit computed property getter body `{ ... }`: strip body completely.
    out.push("{".to_string());
    out.push("}".to_string());
    Ok(())
}

fn emit_swift_container_decl(
    src: &str,
    tokens: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<usize> {
    let Some(open_brace) = find_decl_open_brace(tokens, kw_idx + 1, end) else {
        bail!(
            "malformed Swift type/extension declaration without '{{' at byte offset {}",
            tokens[kw_idx].start
        );
    };
    let Some(close_brace) = find_matching_brace(tokens, open_brace) else {
        bail!(
            "unbalanced '{{' in Swift type/extension declaration at byte offset {}",
            tokens[open_brace].start
        );
    };
    if close_brace >= end {
        bail!(
            "Swift container braces cross scope boundary at byte offset {}",
            tokens[open_brace].start
        );
    }
    let mut i = kw_idx;
    while i < open_brace {
        if matches!(tokens[i].kind, TokenKind::LParen | TokenKind::LBracket) {
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, open_brace, out)?;
        } else {
            out.push(swift_tok_text(src, &tokens[i]).to_string());
            i += 1;
        }
    }
    out.push("{".to_string());
    emit_swift_decl_skeleton(src, tokens, open_brace + 1, close_brace, out)?;
    out.push("}".to_string());
    Ok(close_brace + 1)
}

fn emit_swift_callable_decl(
    src: &str,
    tokens: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<usize> {
    out.push(swift_tok_text(src, &tokens[kw_idx]).to_string());
    let mut i = kw_idx + 1;
    let mut saw_params = false;
    while i < end {
        if matches!(tokens[i].kind, TokenKind::LBrace) {
            let Some(close) = find_matching_brace(tokens, i) else {
                bail!(
                    "unbalanced '{{' in Swift callable body at byte offset {}",
                    tokens[i].start
                );
            };
            if close >= end {
                bail!(
                    "Swift callable body crosses scope boundary at byte offset {}",
                    tokens[i].start
                );
            }
            out.push("{".to_string());
            out.push("}".to_string());
            return Ok(close + 1);
        }
        if matches!(tokens[i].kind, TokenKind::Semicolon) {
            out.push(";".to_string());
            return Ok(i + 1);
        }
        if saw_params
            && tokens[i].had_newline_before
            && !prev_continues_swift_clause(&tokens[i - 1])
            && !continues_callable_signature(&tokens[i])
        {
            return Ok(i);
        }
        if matches!(tokens[i].kind, TokenKind::LParen) {
            saw_params = true;
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::LBracket) {
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        out.push(swift_tok_text(src, &tokens[i]).to_string());
        i += 1;
    }
    Ok(i)
}

fn emit_swift_deinit_decl(
    src: &str,
    tokens: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<usize> {
    out.push(swift_tok_text(src, &tokens[kw_idx]).to_string());
    let i = kw_idx + 1;
    if i >= end || !matches!(tokens[i].kind, TokenKind::LBrace) {
        bail!(
            "malformed Swift deinit without body braces at byte offset {}",
            tokens[kw_idx].start
        );
    }
    let Some(close) = find_matching_brace(tokens, i) else {
        bail!(
            "unbalanced '{{' in Swift deinit body at byte offset {}",
            tokens[i].start
        );
    };
    out.push("{".to_string());
    out.push("}".to_string());
    Ok(close + 1)
}

fn emit_swift_subscript_decl(
    src: &str,
    tokens: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<usize> {
    out.push(swift_tok_text(src, &tokens[kw_idx]).to_string());
    let mut i = kw_idx + 1;
    let mut saw_params = false;
    while i < end {
        if matches!(tokens[i].kind, TokenKind::LBrace) {
            let Some(close) = find_matching_brace(tokens, i) else {
                bail!(
                    "unbalanced '{{' in Swift subscript at byte offset {}",
                    tokens[i].start
                );
            };
            if close >= end {
                bail!(
                    "Swift subscript crosses scope boundary at byte offset {}",
                    tokens[i].start
                );
            }
            emit_swift_accessor_block(src, tokens, i, close, out)?;
            return Ok(close + 1);
        }
        if matches!(tokens[i].kind, TokenKind::Semicolon) {
            out.push(";".to_string());
            return Ok(i + 1);
        }
        if saw_params
            && tokens[i].had_newline_before
            && !prev_continues_swift_clause(&tokens[i - 1])
            && !continues_callable_signature(&tokens[i])
        {
            return Ok(i);
        }
        if matches!(tokens[i].kind, TokenKind::LParen) {
            saw_params = true;
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::LBracket) {
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        out.push(swift_tok_text(src, &tokens[i]).to_string());
        i += 1;
    }
    Ok(i)
}

fn emit_swift_property_decl(
    src: &str,
    tokens: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<usize> {
    out.push(swift_tok_text(src, &tokens[kw_idx]).to_string());
    let mut i = kw_idx + 1;
    let mut after_eq = false;
    while i < end {
        if matches!(tokens[i].kind, TokenKind::Semicolon) {
            out.push(";".to_string());
            return Ok(i + 1);
        }
        if matches!(tokens[i].kind, TokenKind::RBrace) {
            return Ok(i);
        }
        if i > kw_idx + 1
            && tokens[i].had_newline_before
            && !prev_continues_swift_clause(&tokens[i - 1])
            && starts_new_swift_decl(&tokens[i])
        {
            return Ok(i);
        }
        if matches!(tokens[i].kind, TokenKind::Comma) {
            out.push(",".to_string());
            after_eq = false;
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::Eq) {
            out.push("=".to_string());
            after_eq = true;
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::LParen | TokenKind::LBracket) {
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::LBrace) {
            let Some(close) = find_matching_brace(tokens, i) else {
                bail!(
                    "unbalanced '{{' in Swift property declaration at byte offset {}",
                    tokens[i].start
                );
            };
            if close >= end {
                bail!(
                    "Swift property block crosses scope boundary at byte offset {}",
                    tokens[i].start
                );
            }
            let inner = &tokens[i + 1..close];
            if after_eq && !is_explicit_accessor_or_observer_block(inner) {
                // Closure expression in property initializer: strip closure body and keep scanning.
                out.push("{".to_string());
                out.push("}".to_string());
                i = close + 1;
                continue;
            }
            emit_swift_accessor_block(src, tokens, i, close, out)?;
            i = close + 1;
            if i < end && matches!(tokens[i].kind, TokenKind::Comma) {
                out.push(",".to_string());
                after_eq = false;
                i += 1;
                continue;
            }
            return Ok(i);
        }
        out.push(swift_tok_text(src, &tokens[i]).to_string());
        i += 1;
    }
    Ok(i)
}

fn emit_swift_until_decl_end(
    src: &str,
    tokens: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<String>,
    keep_brace_block: bool,
) -> Result<usize> {
    out.push(swift_tok_text(src, &tokens[kw_idx]).to_string());
    let mut i = kw_idx + 1;
    while i < end {
        if matches!(tokens[i].kind, TokenKind::Semicolon) {
            out.push(";".to_string());
            return Ok(i + 1);
        }
        if matches!(tokens[i].kind, TokenKind::RBrace) {
            return Ok(i);
        }
        if i > kw_idx + 1
            && tokens[i].had_newline_before
            && !prev_continues_swift_clause(&tokens[i - 1])
            && starts_new_swift_decl(&tokens[i])
        {
            return Ok(i);
        }
        if matches!(tokens[i].kind, TokenKind::LParen | TokenKind::LBracket) {
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::LBrace) {
            let Some(close) = find_matching_brace(tokens, i) else {
                bail!(
                    "unbalanced '{{' in Swift source at byte offset {}",
                    tokens[i].start
                );
            };
            if keep_brace_block {
                for tok in &tokens[i..=close] {
                    out.push(swift_tok_text(src, tok).to_string());
                }
                return Ok(close + 1);
            }
            out.push("{".to_string());
            out.push("}".to_string());
            i = close + 1;
            continue;
        }
        out.push(swift_tok_text(src, &tokens[i]).to_string());
        i += 1;
    }
    Ok(i)
}

fn emit_swift_decl_skeleton(
    src: &str,
    tokens: &[Token],
    start: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<()> {
    let mut i = start;
    while i < end {
        let preceded_by_dot = i > start && matches!(tokens[i - 1].kind, TokenKind::Dot);
        if !preceded_by_dot && let TokenKind::Ident(kw) = &tokens[i].kind {
            match kw.as_str() {
                "import" => {
                    i = emit_swift_until_decl_end(src, tokens, i, end, out, false)?;
                    continue;
                }
                "struct" | "class" | "actor" | "enum" | "protocol"
                    if is_swift_container_decl(tokens, i, end) =>
                {
                    i = emit_swift_container_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "extension" => {
                    i = emit_swift_container_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "func" => {
                    i = emit_swift_callable_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "init" => {
                    i = emit_swift_callable_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "deinit" => {
                    i = emit_swift_deinit_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "subscript" => {
                    i = emit_swift_subscript_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "var" | "let" => {
                    i = emit_swift_property_decl(src, tokens, i, end, out)?;
                    continue;
                }
                "typealias" | "associatedtype" | "case" | "operator" | "precedencegroup" => {
                    i = emit_swift_until_decl_end(
                        src,
                        tokens,
                        i,
                        end,
                        out,
                        kw == "precedencegroup",
                    )?;
                    continue;
                }
                _ => {}
            }
        }
        if matches!(tokens[i].kind, TokenKind::LBrace) {
            let Some(close) = find_matching_brace(tokens, i) else {
                bail!(
                    "unbalanced '{{' in Swift source at byte offset {}",
                    tokens[i].start
                );
            };
            out.push("{".to_string());
            out.push("}".to_string());
            i = close + 1;
            continue;
        }
        if matches!(tokens[i].kind, TokenKind::LParen | TokenKind::LBracket) {
            i = emit_swift_balanced_group_stripping_closures(src, tokens, i, end, out)?;
            continue;
        }
        out.push(swift_tok_text(src, &tokens[i]).to_string());
        i += 1;
    }
    Ok(())
}

fn scan_swift_scope(
    tokens: &[Token],
    start: usize,
    end: usize,
    scope: &mut Vec<String>,
    out: &mut BTreeMap<String, NominalTypeLayout>,
) {
    let mut i = start;
    while i < end {
        let mut indirect_enum = false;
        let scan_start = i;

        // Skip attributes / modifiers leading into a type declaration.
        while i < end {
            match &tokens[i].kind {
                TokenKind::At => {
                    i += 1;
                    if i < end && matches!(tokens[i].kind, TokenKind::Ident(_)) {
                        i += 1;
                        while i + 1 < end
                            && matches!(tokens[i].kind, TokenKind::Dot)
                            && matches!(tokens[i + 1].kind, TokenKind::Ident(_))
                        {
                            i += 2;
                        }
                        if i < end
                            && matches!(tokens[i].kind, TokenKind::LParen)
                            && let Some(close) = find_matching_delim(
                                tokens,
                                i,
                                &TokenKind::LParen,
                                &TokenKind::RParen,
                            )
                        {
                            i = close + 1;
                        }
                    }
                }
                TokenKind::Ident(s) if s == "indirect" => {
                    indirect_enum = true;
                    i += 1;
                }
                TokenKind::Ident(s)
                    if matches!(
                        s.as_str(),
                        "public"
                            | "internal"
                            | "fileprivate"
                            | "private"
                            | "open"
                            | "package"
                            | "final"
                            | "nonisolated"
                            | "distributed"
                    ) =>
                {
                    i += 1;
                }
                _ => break,
            }
        }

        if i >= end {
            break;
        }

        let preceded_by_dot = i > scan_start && matches!(tokens[i - 1].kind, TokenKind::Dot);
        if !preceded_by_dot && let TokenKind::Ident(kw) = &tokens[i].kind {
            if matches!(kw.as_str(), "struct" | "class" | "actor" | "enum")
                && is_nominal_type_decl(tokens, i, end)
            {
                let kind_str: &'static str = match kw.as_str() {
                    "struct" => "struct",
                    "class" => "class",
                    "actor" => "actor",
                    _ => "enum",
                };
                let type_name = match &tokens[i + 1].kind {
                    TokenKind::Ident(name) => name.clone(),
                    _ => {
                        i += 1;
                        continue;
                    }
                };
                if let Some(open_brace) = find_decl_open_brace(tokens, i + 2, end)
                    && let Some(close_brace) = find_matching_brace(tokens, open_brace)
                {
                    scope.push(type_name);
                    let fq_name = scope.join(".");
                    let members = parse_nominal_members(
                        tokens,
                        open_brace + 1,
                        close_brace,
                        kind_str,
                        scope,
                        out,
                    );
                    insert_unique_layout(
                        out,
                        fq_name,
                        NominalTypeLayout {
                            kind: kind_str,
                            indirect_enum,
                            members,
                        },
                    );
                    scope.pop();
                    i = close_brace + 1;
                    continue;
                }
            } else if kw == "extension"
                && let Some(ext_name) = parse_extension_target_name(tokens, i + 1, end)
                && let Some(open_brace) = find_decl_open_brace(tokens, i + 2, end)
                && let Some(close_brace) = find_matching_brace(tokens, open_brace)
            {
                // Extensions cannot add stored properties, only nested nominal types.
                scope.push(ext_name);
                scan_swift_scope(tokens, open_brace + 1, close_brace, scope, out);
                scope.pop();
                i = close_brace + 1;
                continue;
            }
        }

        // Skip brace blocks of functions/closures so local code doesn't confuse outer state,
        // while still advancing past the current token.
        if matches!(tokens[i].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(tokens, i)
        {
            i = close + 1;
            continue;
        }

        i = i.max(scan_start) + 1;
    }
}

fn is_nominal_type_decl(tokens: &[Token], kw_idx: usize, end: usize) -> bool {
    if kw_idx + 1 >= end {
        return false;
    }
    let TokenKind::Ident(next_ident) = &tokens[kw_idx + 1].kind else {
        return false;
    };
    // Exclude `class func`, `class var`, `class let`, `class subscript`, `class override`, etc.
    if matches!(
        next_ident.as_str(),
        "func"
            | "var"
            | "let"
            | "subscript"
            | "override"
            | "final"
            | "public"
            | "internal"
            | "fileprivate"
            | "private"
            | "open"
            | "package"
            | "static"
            | "dynamic"
            | "lazy"
            | "weak"
            | "unowned"
    ) {
        return false;
    }
    true
}

fn parse_extension_target_name(tokens: &[Token], start: usize, end: usize) -> Option<String> {
    let mut i = start;
    let mut parts = Vec::new();
    while i < end {
        if let TokenKind::Ident(ident) = &tokens[i].kind {
            parts.push(ident.clone());
            i += 1;
            if i < end && matches!(tokens[i].kind, TokenKind::Dot) {
                i += 1;
                continue;
            }
        }
        break;
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

pub(super) fn find_decl_open_brace(tokens: &[Token], mut i: usize, end: usize) -> Option<usize> {
    while i < end {
        match tokens[i].kind {
            TokenKind::LBrace => return Some(i),
            TokenKind::Semicolon => return None,
            TokenKind::LParen => {
                i = find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)? + 1;
            }
            TokenKind::LBracket => {
                i = find_matching_delim(tokens, i, &TokenKind::LBracket, &TokenKind::RBracket)? + 1;
            }
            TokenKind::LAngle => {
                if let Some(close) =
                    find_matching_delim(tokens, i, &TokenKind::LAngle, &TokenKind::RAngle)
                {
                    i = close + 1;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_nominal_members(
    tokens: &[Token],
    start: usize,
    end: usize,
    owner_kind: &'static str,
    scope: &mut Vec<String>,
    out: &mut BTreeMap<String, NominalTypeLayout>,
) -> Vec<StoredMemberSig> {
    let mut members = Vec::new();
    let mut i = start;

    while i < end {
        let mut wrappers: Vec<String> = Vec::new();
        let mut is_static_or_class = false;
        let mut is_indirect_case = false;
        let decl_start = i;

        // Collect attributes & modifiers for a member declaration.
        while i < end {
            match &tokens[i].kind {
                TokenKind::At => {
                    i += 1;
                    if i < end
                        && let TokenKind::Ident(attr_name) = &tokens[i].kind
                    {
                        let mut full_attr = format!("@{attr_name}");
                        i += 1;
                        while i + 1 < end
                            && matches!(tokens[i].kind, TokenKind::Dot)
                            && matches!(tokens[i + 1].kind, TokenKind::Ident(_))
                        {
                            if let TokenKind::Ident(seg) = &tokens[i + 1].kind {
                                full_attr.push('.');
                                full_attr.push_str(seg);
                            }
                            i += 2;
                        }
                        if i < end
                            && matches!(tokens[i].kind, TokenKind::LParen)
                            && let Some(close) = find_matching_delim(
                                tokens,
                                i,
                                &TokenKind::LParen,
                                &TokenKind::RParen,
                            )
                        {
                            i = close + 1;
                        }
                        if is_storage_wrapper_attr(&full_attr) {
                            wrappers.push(full_attr);
                        }
                    }
                }
                TokenKind::Ident(m) if m == "static" => {
                    is_static_or_class = true;
                    i += 1;
                }
                TokenKind::Ident(m) if m == "class" && !is_nominal_type_decl(tokens, i, end) => {
                    is_static_or_class = true;
                    i += 1;
                }
                TokenKind::Ident(m) if m == "indirect" => {
                    is_indirect_case = true;
                    i += 1;
                }
                TokenKind::Ident(m)
                    if matches!(
                        m.as_str(),
                        "public"
                            | "internal"
                            | "fileprivate"
                            | "private"
                            | "open"
                            | "package"
                            | "lazy"
                            | "weak"
                            | "unowned"
                            | "final"
                            | "override"
                            | "dynamic"
                            | "nonisolated"
                            | "mutating"
                            | "nonmutating"
                            | "convenience"
                            | "required"
                    ) =>
                {
                    if matches!(m.as_str(), "weak" | "unowned" | "lazy") {
                        wrappers.push(m.clone());
                    }
                    i += 1;
                    if i < end
                        && matches!(tokens[i].kind, TokenKind::LParen)
                        && let Some(close) =
                            find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)
                    {
                        i = close + 1;
                    }
                }
                _ => break,
            }
        }

        if i >= end {
            break;
        }

        match &tokens[i].kind {
            // Nested nominal type declaration inside this type body.
            TokenKind::Ident(kw)
                if matches!(kw.as_str(), "struct" | "class" | "actor" | "enum")
                    && is_nominal_type_decl(tokens, i, end) =>
            {
                let nested_kind: &'static str = match kw.as_str() {
                    "struct" => "struct",
                    "class" => "class",
                    "actor" => "actor",
                    _ => "enum",
                };
                if let TokenKind::Ident(nested_name) = &tokens[i + 1].kind
                    && let Some(open_brace) = find_decl_open_brace(tokens, i + 2, end)
                    && let Some(close_brace) = find_matching_brace(tokens, open_brace)
                {
                    scope.push(nested_name.clone());
                    let fq = scope.join(".");
                    let nested_members = parse_nominal_members(
                        tokens,
                        open_brace + 1,
                        close_brace,
                        nested_kind,
                        scope,
                        out,
                    );
                    insert_unique_layout(
                        out,
                        fq,
                        NominalTypeLayout {
                            kind: nested_kind,
                            indirect_enum: is_indirect_case,
                            members: nested_members,
                        },
                    );
                    scope.pop();
                    i = close_brace + 1;
                    continue;
                }
                i += 1;
            }
            // Enum case layout
            TokenKind::Ident(kw) if kw == "case" && owner_kind == "enum" => {
                let (case_sigs, next_i) =
                    parse_enum_case_decl(tokens, i + 1, end, is_indirect_case);
                members.extend(case_sigs);
                i = next_i;
            }
            // Property declaration (`let` / `var`, supporting comma-separated bindings)
            TokenKind::Ident(kw) if matches!(kw.as_str(), "let" | "var") => {
                let is_let = kw == "let";
                let (parsed_members, next_i) = parse_property_decls(
                    tokens,
                    i + 1,
                    end,
                    is_let,
                    is_static_or_class || owner_kind == "enum",
                    &wrappers,
                );
                members.extend(parsed_members);
                i = next_i;
            }
            // Methods, initializers, subscripts, typealiases: skip completely.
            TokenKind::Ident(kw)
                if matches!(
                    kw.as_str(),
                    "func" | "init" | "deinit" | "subscript" | "typealias" | "associatedtype"
                ) =>
            {
                i = skip_non_stored_member(tokens, i + 1, end);
            }
            TokenKind::LBrace => {
                if let Some(close) = find_matching_brace(tokens, i) {
                    i = close + 1;
                } else {
                    i += 1;
                }
            }
            _ => {
                i = i.max(decl_start) + 1;
            }
        }
    }

    members
}

fn is_storage_wrapper_attr(attr: &str) -> bool {
    matches!(
        attr,
        "@State"
            | "@StateObject"
            | "@ObservedObject"
            | "@Binding"
            | "@Environment"
            | "@EnvironmentObject"
            | "@AppStorage"
            | "@SceneStorage"
            | "@Published"
            | "@FocusState"
            | "@GestureState"
            | "@FocusedValue"
            | "@FocusedBinding"
            | "@Namespace"
            | "@Bindable"
            | "@Query"
            | "@SwiftUI.State"
            | "@SwiftUI.StateObject"
            | "@SwiftUI.ObservedObject"
            | "@SwiftUI.Binding"
            | "@SwiftUI.Environment"
            | "@SwiftUI.AppStorage"
    )
}

fn parse_enum_case_decl(
    tokens: &[Token],
    mut i: usize,
    end: usize,
    indirect: bool,
) -> (Vec<StoredMemberSig>, usize) {
    let mut out = Vec::new();
    let wrappers = if indirect {
        vec!["indirect".to_string()]
    } else {
        Vec::new()
    };

    while i < end {
        let TokenKind::Ident(case_name) = &tokens[i].kind else {
            break;
        };
        let mut assoc = String::new();
        i += 1;
        if i < end
            && matches!(tokens[i].kind, TokenKind::LParen)
            && let Some(close) =
                find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)
        {
            assoc = normalize_token_slice(&tokens[i..=close]);
            i = close + 1;
        }
        // Skip optional raw value initializer `= "foo"`
        if i < end && matches!(tokens[i].kind, TokenKind::Eq) {
            i += 1;
            while i < end
                && !matches!(tokens[i].kind, TokenKind::Comma | TokenKind::Semicolon)
                && !tokens[i].had_newline_before
            {
                i += 1;
            }
        }
        out.push(StoredMemberSig {
            wrappers: wrappers.clone(),
            name: case_name.clone(),
            layout_type: if assoc.is_empty() {
                "case".to_string()
            } else {
                format!("case{assoc}")
            },
        });
        if i < end && matches!(tokens[i].kind, TokenKind::Comma) {
            i += 1;
            continue;
        }
        break;
    }

    if i < end && matches!(tokens[i].kind, TokenKind::Semicolon) {
        i += 1;
    }
    (out, i)
}

fn parse_property_decls(
    tokens: &[Token],
    mut i: usize,
    end: usize,
    is_let: bool,
    ignore_storage: bool,
    wrappers: &[String],
) -> (Vec<StoredMemberSig>, usize) {
    let mut out = Vec::new();
    loop {
        let (maybe_member, next_i) =
            parse_property_decl(tokens, i, end, is_let, ignore_storage, wrappers.to_vec());
        if let Some(m) = maybe_member {
            out.push(m);
        }
        i = next_i;
        if i < end && matches!(tokens[i].kind, TokenKind::Comma) {
            i += 1;
            continue;
        }
        break;
    }
    if i < end && matches!(tokens[i].kind, TokenKind::Semicolon) {
        i += 1;
    }
    (out, i)
}

fn parse_property_decl(
    tokens: &[Token],
    mut i: usize,
    end: usize,
    is_let: bool,
    ignore_storage: bool,
    wrappers: Vec<String>,
) -> (Option<StoredMemberSig>, usize) {
    let Some(TokenKind::Ident(prop_name)) = tokens.get(i).map(|t| &t.kind).cloned() else {
        return (None, i.min(end));
    };
    i += 1;

    // Optional explicit type annotation `: Type`
    let mut explicit_type = String::new();
    if i < end && matches!(tokens[i].kind, TokenKind::Colon) {
        i += 1;
        let type_start = i;
        while i < end {
            if matches!(
                tokens[i].kind,
                TokenKind::Eq | TokenKind::LBrace | TokenKind::Semicolon | TokenKind::Comma
            ) {
                break;
            }
            if i > type_start && tokens[i].had_newline_before && starts_new_member(&tokens[i]) {
                break;
            }
            match tokens[i].kind {
                TokenKind::LParen => {
                    if let Some(c) =
                        find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)
                    {
                        i = c + 1;
                        continue;
                    }
                }
                TokenKind::LBracket => {
                    if let Some(c) =
                        find_matching_delim(tokens, i, &TokenKind::LBracket, &TokenKind::RBracket)
                    {
                        i = c + 1;
                        continue;
                    }
                }
                TokenKind::LAngle => {
                    if let Some(c) =
                        find_matching_delim(tokens, i, &TokenKind::LAngle, &TokenKind::RAngle)
                    {
                        i = c + 1;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        explicit_type = normalize_token_slice(&tokens[type_start..i]);
    }

    // Optional default initializer `= expr`
    let mut has_initializer = false;
    let mut inferred_type = String::new();
    if i < end && matches!(tokens[i].kind, TokenKind::Eq) {
        has_initializer = true;
        i += 1;
        let init_start = i;
        while i < end {
            if matches!(tokens[i].kind, TokenKind::Semicolon | TokenKind::Comma) {
                break;
            }
            if i > init_start && tokens[i].had_newline_before && starts_new_member(&tokens[i]) {
                break;
            }
            if matches!(tokens[i].kind, TokenKind::LBrace) {
                // Could be a trailing closure on the initializer OR `willSet`/`didSet` observer.
                if let Some(close) = find_matching_brace(tokens, i) {
                    if is_property_observer_block(&tokens[i + 1..close]) {
                        // Observer block terminates the initializer.
                        inferred_type = infer_expr_layout_type(&tokens[init_start..i]);
                        i = close + 1;
                        if i < end && matches!(tokens[i].kind, TokenKind::Semicolon) {
                            i += 1;
                        }
                        let layout_type = if !explicit_type.is_empty() {
                            explicit_type
                        } else {
                            inferred_type
                        };
                        let sig = if ignore_storage {
                            None
                        } else {
                            Some(StoredMemberSig {
                                wrappers,
                                name: prop_name,
                                layout_type,
                            })
                        };
                        return (sig, i);
                    }
                    i = close + 1;
                    continue;
                }
            }
            match tokens[i].kind {
                TokenKind::LParen => {
                    if let Some(c) =
                        find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)
                    {
                        i = c + 1;
                        continue;
                    }
                }
                TokenKind::LBracket => {
                    if let Some(c) =
                        find_matching_delim(tokens, i, &TokenKind::LBracket, &TokenKind::RBracket)
                    {
                        i = c + 1;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        inferred_type = infer_expr_layout_type(&tokens[init_start..i]);
    }

    // Optional `{ ... }` block without initializer: computed property UNLESS `willSet`/`didSet`.
    let mut is_computed = false;
    if !has_initializer
        && i < end
        && matches!(tokens[i].kind, TokenKind::LBrace)
        && let Some(close) = find_matching_brace(tokens, i)
    {
        if !is_let && !is_property_observer_block(&tokens[i + 1..close]) {
            is_computed = true;
        }
        i = close + 1;
    }

    if i < end && matches!(tokens[i].kind, TokenKind::Semicolon) {
        i += 1;
    }

    if ignore_storage || is_computed {
        return (None, i);
    }

    let layout_type = if !explicit_type.is_empty() {
        explicit_type
    } else if !inferred_type.is_empty() {
        inferred_type
    } else {
        "<inferred>".to_string()
    };

    (
        Some(StoredMemberSig {
            wrappers,
            name: prop_name,
            layout_type,
        }),
        i,
    )
}

fn is_property_observer_block(inner: &[Token]) -> bool {
    let idx = skip_attributes_and_modifiers(inner, 0);
    matches!(
        inner.get(idx).map(|t| &t.kind),
        Some(TokenKind::Ident(s)) if matches!(s.as_str(), "willSet" | "didSet")
    )
}

fn starts_new_member(tok: &Token) -> bool {
    match &tok.kind {
        TokenKind::At => true,
        TokenKind::Ident(s) => matches!(
            s.as_str(),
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
                | "typealias"
                | "case"
                | "public"
                | "internal"
                | "fileprivate"
                | "private"
                | "open"
                | "package"
                | "static"
                | "lazy"
                | "weak"
                | "unowned"
                | "override"
                | "final"
                | "dynamic"
                | "nonisolated"
                | "mutating"
                | "indirect"
        ),
        _ => false,
    }
}

fn skip_non_stored_member(tokens: &[Token], mut i: usize, end: usize) -> usize {
    let start = i;
    while i < end {
        if matches!(tokens[i].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(tokens, i)
        {
            return close + 1;
        }
        if matches!(tokens[i].kind, TokenKind::Semicolon) {
            return i + 1;
        }
        if i > start && tokens[i].had_newline_before && starts_new_member(&tokens[i]) {
            return i;
        }
        match tokens[i].kind {
            TokenKind::LParen => {
                if let Some(c) =
                    find_matching_delim(tokens, i, &TokenKind::LParen, &TokenKind::RParen)
                {
                    i = c + 1;
                    continue;
                }
            }
            TokenKind::LBracket => {
                if let Some(c) =
                    find_matching_delim(tokens, i, &TokenKind::LBracket, &TokenKind::RBracket)
                {
                    i = c + 1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

fn infer_expr_layout_type(expr: &[Token]) -> String {
    let Some(first) = expr.first() else {
        return "<inferred>".to_string();
    };
    match &first.kind {
        TokenKind::StringLit => "String".to_string(),
        TokenKind::NumberLit => "Number".to_string(),
        TokenKind::Ident(s) if s == "true" || s == "false" => "Bool".to_string(),
        TokenKind::Ident(s) if s == "nil" => "Optional".to_string(),
        TokenKind::LBracket => "Collection".to_string(),
        TokenKind::Ident(s) => {
            // Preserve constructor or static factory head (e.g. `ViewModel(...)` -> `ViewModel`).
            let mut head = s.clone();
            let mut idx = 1usize;
            while idx + 1 < expr.len() && matches!(expr[idx].kind, TokenKind::Dot) {
                if let TokenKind::Ident(seg) = &expr[idx + 1].kind {
                    head.push('.');
                    head.push_str(seg);
                    idx += 2;
                } else {
                    break;
                }
            }
            format!("expr:{head}")
        }
        _ => format!("expr:{}", normalize_token_slice(expr)),
    }
}

fn normalize_token_slice(tokens: &[Token]) -> String {
    let mut out = String::new();
    for tok in tokens {
        match &tok.kind {
            TokenKind::Ident(s) => out.push_str(s),
            TokenKind::StringLit => out.push_str("\"\""),
            TokenKind::NumberLit => out.push('0'),
            TokenKind::LBrace => out.push('{'),
            TokenKind::RBrace => out.push('}'),
            TokenKind::LParen => out.push('('),
            TokenKind::RParen => out.push(')'),
            TokenKind::LBracket => out.push('['),
            TokenKind::RBracket => out.push(']'),
            TokenKind::LAngle => out.push('<'),
            TokenKind::RAngle => out.push('>'),
            TokenKind::Colon => out.push(':'),
            TokenKind::Semicolon => out.push(';'),
            TokenKind::Comma => out.push(','),
            TokenKind::Dot => out.push('.'),
            TokenKind::Eq => out.push('='),
            TokenKind::At => out.push('@'),
            TokenKind::Hash => out.push('#'),
            TokenKind::Arrow => out.push_str("->"),
            TokenKind::Other(c) => out.push(*c),
        }
    }
    out
}
