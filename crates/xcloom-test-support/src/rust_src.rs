//! A small Rust source lexer for tests that read the workspace's own sources: drop
//! `#[cfg(test)]` items and walk past comments, strings and delimiters. Used by the CLI's
//! error-code drift tests and the server's explain-coverage test.

/// Removes every `#[cfg(test)]` and `#[cfg(all(..., test, ...))]` item, statement, parameter,
/// field, variant, or match arm from Rust source. Uses a single-pass lexer so comments,
/// normal/byte/C strings, raw/byte-raw/C-raw strings, and UTF-8 char literals never trigger a
/// false match or end a target early, and tracks the enclosing delimiter stack so `;` inside
/// `[T; N]` and comma-terminated parameters/fields are handled accurately.
pub fn strip_cfg_test_items(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut delims: Vec<u8> = Vec::new();
    let mut copied = 0usize;
    let mut i = 0usize;

    while i < b.len() {
        if let Some(next) = skip_rust_non_code(src, i) {
            i = next;
            continue;
        }
        match b[i] {
            b'#' => {
                if let Some((inner_start, inner_end, attr_end)) = try_parse_outer_attr(src, i) {
                    if is_cfg_test_attr(&src[inner_start..inner_end]) {
                        out.push_str(&src[copied..i]);
                        let end = skip_cfg_test_target(src, attr_end, delims.last().copied());
                        copied = end;
                        i = end;
                        continue;
                    }
                    i = attr_end;
                    continue;
                }
            }
            b'{' | b'(' | b'[' => delims.push(b[i]),
            b'}' | b')' | b']' => {
                let expected = match b[i] {
                    b'}' => b'{',
                    b')' => b'(',
                    _ => b'[',
                };
                if delims.last() == Some(&expected) {
                    delims.pop();
                }
            }
            _ => {}
        }
        i += 1;
    }

    out.push_str(&src[copied..]);
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn skip_quoted_string(b: &[u8], quote_pos: usize) -> usize {
    let mut j = quote_pos + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j = (j + 2).min(b.len()),
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

/// Skips a Rust char (or byte) literal starting at `quote_pos`, distinguishing `'a'` / `'é'` /
/// `'—'` / `'\''` / `'\u{...}'` from lifetimes such as `'a` and `'static`.
fn skip_char_literal(src: &str, quote_pos: usize) -> Option<usize> {
    let b = src.as_bytes();
    if b.get(quote_pos) != Some(&b'\'') {
        return None;
    }
    if b.get(quote_pos + 1) == Some(&b'\\') {
        let mut j = quote_pos + 2;
        if j < b.len() {
            j += 1;
        }
        while j < b.len() && b[j] != b'\n' && b[j] != b'\r' {
            if b[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        return None;
    }
    let rest = src.get(quote_pos + 1..)?;
    let ch = rest.chars().next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' {
        return None;
    }
    let close = quote_pos + 1 + ch.len_utf8();
    (b.get(close) == Some(&b'\'')).then_some(close + 1)
}

/// If a comment (`//`, nested `/* ... */`) or literal (`"..."`, `b"..."`, `c"..."`, `r#"..."#`,
/// `br#"..."#`, `cr#"..."#`, `'c'`, `b'c'`) starts at `i`, returns the byte offset right after it.
pub fn skip_rust_non_code(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    let &ch = b.get(i)?;
    match ch {
        b'/' if b.get(i + 1) == Some(&b'/') => {
            let mut j = i + 2;
            while j < b.len() && b[j] != b'\n' {
                j += 1;
            }
            Some(j)
        }
        b'/' if b.get(i + 1) == Some(&b'*') => {
            let mut j = i + 2;
            let mut nest = 1usize;
            while j < b.len() && nest > 0 {
                if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                    nest += 1;
                    j += 2;
                } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                    nest -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            Some(j)
        }
        b'r' | b'b' | b'c' if i == 0 || !is_ident_byte(b[i - 1]) => {
            let raw_start = if ch == b'r' {
                Some(i + 1)
            } else if b.get(i + 1) == Some(&b'r') {
                Some(i + 2)
            } else {
                None
            };
            if let Some(mut j) = raw_start {
                let mut hashes = 0usize;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    j += 1;
                    while j < b.len() {
                        if b[j] == b'"'
                            && b.get(j + 1..j + 1 + hashes)
                                .is_some_and(|h| h.iter().all(|&c| c == b'#'))
                        {
                            return Some(j + 1 + hashes);
                        }
                        j += 1;
                    }
                    return Some(b.len());
                }
            }
            if (ch == b'b' || ch == b'c') && b.get(i + 1) == Some(&b'"') {
                return Some(skip_quoted_string(b, i + 1));
            }
            if ch == b'b' && b.get(i + 1) == Some(&b'\'') {
                return skip_char_literal(src, i + 1);
            }
            None
        }
        b'"' => Some(skip_quoted_string(b, i)),
        b'\'' => skip_char_literal(src, i),
        _ => None,
    }
}

fn skip_ws_and_comments(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if b[i] == b'/'
            && matches!(b.get(i + 1), Some(b'/' | b'*'))
            && let Some(next) = skip_rust_non_code(src, i)
        {
            i = next;
        } else {
            break;
        }
    }
    i
}

fn read_ident(src: &str, i: usize) -> (&str, usize) {
    let b = src.as_bytes();
    if !b
        .get(i)
        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
    {
        return ("", i);
    }
    let mut j = i + 1;
    while b
        .get(j)
        .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
    {
        j += 1;
    }
    (&src[i..j], j)
}

pub fn find_matching_delim(src: &str, open_pos: usize, open: u8, close: u8) -> Option<usize> {
    let b = src.as_bytes();
    if b.get(open_pos) != Some(&open) {
        return None;
    }
    let mut depth = 1usize;
    let mut j = open_pos + 1;
    while j < b.len() {
        if let Some(next) = skip_rust_non_code(src, j) {
            j = next;
            continue;
        }
        if b[j] == open {
            depth += 1;
        } else if b[j] == close {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
        j += 1;
    }
    None
}

/// Parses an outer attribute `#[...]` starting at `hash_pos`, returning
/// `(inner_start, inner_end, attr_end)`. Inner attributes `#![...]` return `None`.
pub fn try_parse_outer_attr(src: &str, hash_pos: usize) -> Option<(usize, usize, usize)> {
    let b = src.as_bytes();
    if b.get(hash_pos) != Some(&b'#') {
        return None;
    }
    let open = skip_ws_and_comments(src, hash_pos + 1);
    if b.get(open) != Some(&b'[') {
        return None;
    }
    let close = find_matching_delim(src, open, b'[', b']')?;
    Some((open + 1, close, close + 1))
}

pub fn split_top_level_commas(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(next) = skip_rust_non_code(s, i) {
            i = next;
            continue;
        }
        match b[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b',' if paren == 0 && bracket == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn is_cfg_test_predicate(pred: &str) -> bool {
    let i = skip_ws_and_comments(pred, 0);
    let (word, after_word) = read_ident(pred, i);
    let after = skip_ws_and_comments(pred, after_word);
    if word == "test" && after == pred.len() {
        return true;
    }
    if word == "all" && pred.as_bytes().get(after) == Some(&b'(') {
        let Some(close) = find_matching_delim(pred, after, b'(', b')') else {
            return false;
        };
        if skip_ws_and_comments(pred, close + 1) != pred.len() {
            return false;
        }
        return split_top_level_commas(&pred[after + 1..close])
            .into_iter()
            .any(is_cfg_test_predicate);
    }
    false
}

/// Returns `true` when the inside of `#[...]` is `cfg(test)` or `cfg(all(..., test, ...))`.
/// Never matches `cfg(any(..., test))`, `cfg(not(test))`, or `cfg_attr(test, ...)`.
pub fn is_cfg_test_attr(inner: &str) -> bool {
    let i = skip_ws_and_comments(inner, 0);
    let (word, after_word) = read_ident(inner, i);
    if word != "cfg" {
        return false;
    }
    let open = skip_ws_and_comments(inner, after_word);
    let Some(close) = find_matching_delim(inner, open, b'(', b')') else {
        return false;
    };
    if skip_ws_and_comments(inner, close + 1) != inner.len() {
        return false;
    }
    is_cfg_test_predicate(&inner[open + 1..close])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetMode {
    /// Inside `(...)` or `[...]`: stops at `,` (consuming it) or right before `)` / `]`.
    ParenOrBracket,
    /// `use`, `type`, `static`, `let`, non-fn `const`, `return`, `break`, `continue`:
    /// stops at `;` (consuming it) or right before an unmatched `}`.
    Semicolon,
    /// Block-bodied item/control flow or top-level item: stops at `;` or closing `}` of a
    /// balanced `{...}` (continuing past `else`), never on `,`.
    ItemOrBlock,
    /// Struct field, struct-literal field, enum variant, match arm, expression statement,
    /// macro call, or bare block inside `{...}`.
    CommaOrStmt,
}

fn classify_cfg_test_target(src: &str, mut i: usize, enclosing: Option<u8>) -> (usize, TargetMode) {
    let b = src.as_bytes();
    loop {
        i = skip_ws_and_comments(src, i);
        if b.get(i) == Some(&b'#')
            && let Some((_, _, attr_end)) = try_parse_outer_attr(src, i)
        {
            i = attr_end;
            continue;
        }
        break;
    }
    if matches!(enclosing, Some(b'(' | b'[')) {
        return (i, TargetMode::ParenOrBracket);
    }

    let (first_word, after_first) = read_ident(src, i);
    let (had_pub, kw_pos) = if first_word == "pub" {
        let p = skip_ws_and_comments(src, after_first);
        let after_vis = if b.get(p) == Some(&b'(') {
            find_matching_delim(src, p, b'(', b')').map_or(p, |close| close + 1)
        } else {
            p
        };
        (true, skip_ws_and_comments(src, after_vis))
    } else {
        (false, i)
    };

    let (kw, after_kw) = read_ident(src, kw_pos);
    let mode = match kw {
        "use" | "type" | "static" => TargetMode::Semicolon,
        "let" | "return" | "break" | "continue" if !had_pub => TargetMode::Semicolon,
        "const" => {
            let next_pos = skip_ws_and_comments(src, after_kw);
            let (next_kw, _) = read_ident(src, next_pos);
            if matches!(next_kw, "fn" | "unsafe" | "extern") || b.get(next_pos) == Some(&b'{') {
                TargetMode::ItemOrBlock
            } else {
                TargetMode::Semicolon
            }
        }
        "fn" | "struct" | "enum" | "trait" | "impl" | "mod" | "extern" | "async" | "unsafe" => {
            TargetMode::ItemOrBlock
        }
        "union" => {
            let next_pos = skip_ws_and_comments(src, after_kw);
            if enclosing.is_none()
                || b.get(next_pos)
                    .is_some_and(|&c| c != b':' && c != b',' && c != b'}')
            {
                TargetMode::ItemOrBlock
            } else {
                TargetMode::CommaOrStmt
            }
        }
        "if" | "for" | "while" | "loop" | "match" if !had_pub => TargetMode::ItemOrBlock,
        _ if enclosing.is_none() => TargetMode::ItemOrBlock,
        _ => TargetMode::CommaOrStmt,
    };
    (i, mode)
}

/// Byte offset just past the target annotated by `#[cfg(test)]` starting at `start`.
fn skip_cfg_test_target(src: &str, start: usize, enclosing: Option<u8>) -> usize {
    let b = src.as_bytes();
    let (mut i, mode) = classify_cfg_test_target(src, start, enclosing);
    let started_with_brace = b.get(i) == Some(&b'{');
    let mut brace = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut seen_fat_arrow = false;
    let mut had_bang = false;

    while i < b.len() {
        if let Some(next) = skip_rust_non_code(src, i) {
            i = next;
            continue;
        }
        let at_entry = brace == 0 && paren == 0 && bracket == 0;
        match b[i] {
            b'{' => brace += 1,
            b'}' => {
                if brace == 0 {
                    return i;
                }
                brace -= 1;
                if brace == 0 && paren == 0 && bracket == 0 {
                    match mode {
                        TargetMode::ParenOrBracket | TargetMode::Semicolon => {}
                        TargetMode::ItemOrBlock => {
                            let next = skip_ws_and_comments(src, i + 1);
                            if read_ident(src, next).0 == "else"
                                || (b.get(next) == Some(&b'.') && b.get(next + 1) != Some(&b'.'))
                                || b.get(next) == Some(&b'?')
                            {
                                i += 1;
                                continue;
                            }
                            return i + 1;
                        }
                        TargetMode::CommaOrStmt => {
                            let next = skip_ws_and_comments(src, i + 1);
                            if read_ident(src, next).0 == "else" {
                                i += 1;
                                continue;
                            }
                            if (b.get(next) == Some(&b'.') && b.get(next + 1) != Some(&b'.'))
                                || b.get(next) == Some(&b'?')
                            {
                                i += 1;
                                continue;
                            }
                            if !started_with_brace
                                && !seen_fat_arrow
                                && (b.get(next..next + 2) == Some(b"=>")
                                    || (!had_bang && b.get(next) == Some(&b'|')))
                            {
                                i += 1;
                                continue;
                            }
                            if matches!(b.get(next), Some(b',' | b';')) {
                                return next + 1;
                            }
                            return i + 1;
                        }
                    }
                }
            }
            b'(' => paren += 1,
            b')' => {
                if paren == 0 {
                    return i;
                }
                paren -= 1;
            }
            b'[' => bracket += 1,
            b']' => {
                if bracket == 0 {
                    return i;
                }
                bracket -= 1;
            }
            b';' if at_entry && mode != TargetMode::ParenOrBracket => return i + 1,
            b',' if at_entry
                && matches!(mode, TargetMode::ParenOrBracket | TargetMode::CommaOrStmt) =>
            {
                return i + 1;
            }
            b'=' if at_entry && b.get(i + 1) == Some(&b'>') => {
                seen_fat_arrow = true;
                i += 2;
                continue;
            }
            b'!' if at_entry => {
                had_bang = true;
            }
            _ => {}
        }
        i += 1;
    }
    b.len()
}

#[cfg(test)]
#[path = "rust_src_tests.rs"]
mod tests;
