//! Swift layout signatures and the rule hot patches are checked by (shared with `xcloom-canvas`
//! through [`DirectHotIndex::swift_layout_signatures`] and [`DirectHotIndex::changed_layout_types`]).
//! A lexer-level scan: comments and string literals are blanked first, then each nominal type's
//! ABI-relevant members are recorded in declaration order.

use super::*;

/// Skip a Swift string literal (normal, multiline `"""..."""`, or raw `#"..."#` / `#"""..."""#`)
/// including arbitrarily nested string interpolations `\(dict["a"])` / `\#(...)`, preserving
/// newlines and emitting `""` at top level so type classification still sees a String literal.
fn skip_swift_string_literal_for_layout(
    bytes: &[u8],
    start: usize,
    out: &mut Vec<u8>,
    emit_quotes: bool,
) -> usize {
    let mut i = start;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        if emit_quotes {
            out.extend_from_slice(&bytes[start..i]);
        }
        return i;
    }
    let is_multiline = bytes.get(i..i + 3) == Some(b"\"\"\"");
    i += if is_multiline { 3 } else { 1 };
    if emit_quotes {
        out.extend_from_slice(b"\"\"");
    }

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let after_bs = i + 1;
            let has_hash_match = after_bs + hashes <= bytes.len()
                && bytes[after_bs..after_bs + hashes]
                    .iter()
                    .all(|&b| b == b'#');
            if has_hash_match {
                let after_hashes = after_bs + hashes;
                if bytes.get(after_hashes) == Some(&b'(') {
                    // Balanced string interpolation `\( ... )` or `\#( ... )` which may contain
                    // nested quotes, raw strings, comments, or nested interpolations.
                    i = after_hashes + 1;
                    let mut p_depth = 1usize;
                    let mut blk_depth = 0usize;
                    while i < bytes.len() && p_depth > 0 {
                        let b = bytes[i];
                        let next = bytes.get(i + 1).copied();
                        if blk_depth > 0 {
                            if b == b'/' && next == Some(b'*') {
                                blk_depth += 1;
                                i += 2;
                            } else if b == b'*' && next == Some(b'/') {
                                blk_depth -= 1;
                                i += 2;
                            } else {
                                if b == b'\n' {
                                    out.push(b'\n');
                                }
                                i += 1;
                            }
                            continue;
                        }
                        if b == b'/' && next == Some(b'/') {
                            i += 2;
                            while i < bytes.len() && bytes[i] != b'\n' {
                                i += 1;
                            }
                            continue;
                        }
                        if b == b'/' && next == Some(b'*') {
                            blk_depth = 1;
                            i += 2;
                            continue;
                        }
                        if b == b'"' {
                            i = skip_swift_string_literal_for_layout(bytes, i, out, false);
                            continue;
                        }
                        if b == b'#' {
                            let mut h = i;
                            while h < bytes.len() && bytes[h] == b'#' {
                                h += 1;
                            }
                            if bytes.get(h) == Some(&b'"') {
                                i = skip_swift_string_literal_for_layout(bytes, i, out, false);
                                continue;
                            }
                        }
                        match b {
                            b'(' => p_depth += 1,
                            b')' => p_depth -= 1,
                            b'\n' => out.push(b'\n'),
                            _ => {}
                        }
                        i += 1;
                    }
                    continue;
                }
                if after_hashes < bytes.len() {
                    if bytes[after_hashes] == b'\n' {
                        out.push(b'\n');
                    }
                    i = after_hashes + 1;
                    continue;
                }
                i = after_hashes;
                continue;
            }
            i += 1;
            continue;
        }

        if is_multiline {
            if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                let after_q = i + 3;
                if after_q + hashes <= bytes.len()
                    && bytes[after_q..after_q + hashes].iter().all(|&b| b == b'#')
                {
                    return after_q + hashes;
                }
            }
        } else if bytes[i] == b'"' {
            let after_q = i + 1;
            if after_q + hashes <= bytes.len()
                && bytes[after_q..after_q + hashes].iter().all(|&b| b == b'#')
            {
                return after_q + hashes;
            }
        }

        if bytes[i] == b'\n' {
            out.push(b'\n');
        }
        i += 1;
    }
    i
}

/// Scrub Swift comments and string literal contents while preserving braces `{}` and newlines so
/// nominal `struct`/`class`/`actor` stored-property extraction is unaffected by comments/strings.
/// Correctly handles raw strings (`#"..."#`, `##"..."##`), multiline strings (`"""..."""`), and
/// nested quotes inside string interpolations (`"\(dict["a"])"`).
fn scrub_swift_for_layout_scan(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        if block_depth > 0 {
            if b == b'/' && next == Some(b'*') {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && next == Some(b'/') {
                block_depth -= 1;
                out.push(b' ');
                i += 2;
            } else {
                if b == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == Some(b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'"' {
            i = skip_swift_string_literal_for_layout(bytes, i, &mut out, true);
            continue;
        }
        if b == b'#' {
            let mut h = i;
            while h < bytes.len() && bytes[h] == b'#' {
                h += 1;
            }
            if bytes.get(h) == Some(&b'"') {
                i = skip_swift_string_literal_for_layout(bytes, i, &mut out, true);
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_swift_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// A token that names something: an identifier or a backticked one (`` `default` ``).
fn is_name_token(tok: &str) -> bool {
    tok.as_bytes()
        .first()
        .is_some_and(|&b| is_swift_ident_char(b) || b == b'`')
}

/// `<` at `idx` opens a generic argument or parameter list: it follows a name directly
/// (`Array<Int>`, `func f<T>`) and is not an operator (`<<`, `<=`, `a < b`).
fn opens_generic(bytes: &[u8], idx: usize) -> bool {
    idx > 0
        && (is_swift_ident_char(bytes[idx - 1]) || bytes[idx - 1] == b'`')
        && !matches!(bytes.get(idx + 1), Some(b'<' | b'='))
}

/// `>` at `idx` closes an open generic list: not the arrow `->`, not `>>` or `>=` after an
/// operator.
fn closes_generic(bytes: &[u8], idx: usize, depth: usize) -> bool {
    depth > 0 && !(idx > 0 && bytes[idx - 1] == b'-') && bytes.get(idx + 1) != Some(&b'=')
}

fn next_swift_token(s: &str, mut pos: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }
    // A backticked identifier is one token, backticks included: `` let `default`: Int ``.
    if bytes[pos] == b'`'
        && let Some(len) = bytes[pos + 1..]
            .iter()
            .position(|&b| b == b'`' || b == b'\n')
        && bytes[pos + 1 + len] == b'`'
        && len > 0
    {
        let end = pos + len + 2;
        return Some((&s[pos..end], end));
    }
    if is_swift_ident_char(bytes[pos]) || bytes[pos] == b'@' {
        let start = pos;
        pos += 1;
        while pos < bytes.len() && is_swift_ident_char(bytes[pos]) {
            pos += 1;
        }
        Some((&s[start..pos], pos))
    } else {
        let ch_len = s[pos..].chars().next().map(char::len_utf8).unwrap_or(1);
        Some((&s[pos..pos + ch_len], pos + ch_len))
    }
}

fn is_abi_relevant_type_attr(tok: &str) -> bool {
    matches!(tok, "@Observable" | "@Model")
}

fn is_abi_relevant_prop_attr(tok: &str) -> bool {
    matches!(
        tok,
        "@Observable"
            | "@Model"
            | "@State"
            | "@Binding"
            | "@StateObject"
            | "@ObservedObject"
            | "@Environment"
            | "@EnvironmentObject"
            | "@AppStorage"
            | "@SceneStorage"
            | "@Published"
            | "@ObservationIgnored"
            | "@FocusState"
            | "@Query"
            | "@Bindable"
            | "@ScaledMetric"
            | "@FetchRequest"
            | "@SectionedFetchRequest"
    )
}

fn find_matching_delim(s: &str, open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&open) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn split_top_level_byte(s: &str, delim: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut p_depth = 0usize;
    let mut b_depth = 0usize;
    let mut c_depth = 0usize;
    let mut a_depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => p_depth += 1,
            b')' => p_depth = p_depth.saturating_sub(1),
            b'[' => b_depth += 1,
            b']' => b_depth = b_depth.saturating_sub(1),
            b'{' => c_depth += 1,
            b'}' => c_depth = c_depth.saturating_sub(1),
            b'<' if p_depth == 0 && b_depth == 0 && c_depth == 0 && opens_generic(bytes, idx) => {
                a_depth += 1
            }
            b'>' if p_depth == 0
                && b_depth == 0
                && c_depth == 0
                && closes_generic(bytes, idx, a_depth) =>
            {
                a_depth -= 1
            }
            x if x == delim && p_depth == 0 && b_depth == 0 && c_depth == 0 && a_depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn is_swift_numeric_literal(raw: &str) -> Option<&'static str> {
    let s = raw.trim().trim_start_matches(['+', '-']).trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_digit() {
        return None;
    }
    if s.contains("..") {
        return None;
    }
    if let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex_body.is_empty() {
            return None;
        }
        let valid = hex_body
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'_' | b'.' | b'p' | b'P' | b'+' | b'-'));
        if !valid {
            return None;
        }
        return if hex_body.contains(['.', 'p', 'P']) {
            Some("Double")
        } else {
            Some("Int")
        };
    }
    if let Some(bin_body) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        return (!bin_body.is_empty() && bin_body.bytes().all(|b| matches!(b, b'0' | b'1' | b'_')))
            .then_some("Int");
    }
    if let Some(oct_body) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        return (!oct_body.is_empty() && oct_body.bytes().all(|b| matches!(b, b'0'..=b'7' | b'_')))
            .then_some("Int");
    }
    let valid = s
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'e' | b'E' | b'+' | b'-'));
    if !valid {
        return None;
    }
    if s.contains(['.', 'e', 'E']) {
        Some("Double")
    } else {
        Some("Int")
    }
}

/// Classify the static inferred type of an unannotated Swift stored-property initializer (already
/// stripped of string contents and comments by [`scrub_swift_for_layout_scan`]) so literal default
/// edits (`var title = "Hello"` -> `"World"`, `var n = 1` -> `2`, `Color(red: 0.1)` -> `0.9`) stay
/// hot-patchable while type changes (`1` -> `"one"`, `1` -> `1.5`, `[Int]()` -> `[String]()`)
/// trigger a full rebuild.
fn classify_swift_initializer_type(raw_init: &str) -> String {
    fn norm(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    let mut s = raw_init.trim();
    if let Some(rest) = s.strip_prefix('=') {
        s = rest.trim();
    }
    s = s.trim_end_matches(';').trim();
    if s.is_empty() {
        return "empty".to_string();
    }

    // Strip redundant outer parens `(expr)` when not a tuple.
    while s.starts_with('(') {
        if let Some(end) = find_matching_delim(s, 0, b'(', b')')
            && end + 1 == s.len()
        {
            let inner = s[1..end].trim();
            let parts = split_top_level_byte(inner, b',');
            if parts.len() == 1 {
                s = inner;
                continue;
            }
        }
        break;
    }

    // Check top-level explicit type cast `expr as Type` / `as? Type` / `as! Type`.
    {
        let bytes = s.as_bytes();
        let mut p = 0usize;
        let mut b = 0usize;
        let mut c = 0usize;
        let mut idx = 0usize;
        while idx + 2 < bytes.len() {
            match bytes[idx] {
                b'(' => p += 1,
                b')' => p = p.saturating_sub(1),
                b'[' => b += 1,
                b']' => b = b.saturating_sub(1),
                b'{' => c += 1,
                b'}' => c = c.saturating_sub(1),
                _ => {}
            }
            if p == 0 && b == 0 && c == 0 && bytes[idx].is_ascii_whitespace() {
                let rest = &s[idx..].trim_start();
                for op in ["as? ", "as! ", "as "] {
                    if let Some(target_ty) = rest.strip_prefix(op) {
                        let ty = norm(target_ty);
                        if !ty.is_empty() {
                            let tag = op.trim();
                            return format!("cast({tag} {ty})");
                        }
                    }
                }
            }
            idx += 1;
        }
    }

    if s == "true" || s == "false" {
        return "Bool".to_string();
    }
    if s == "nil" {
        return "nil".to_string();
    }
    if s == "\"\"" {
        return "String".to_string();
    }
    if let Some(num_ty) = is_swift_numeric_literal(s) {
        return num_ty.to_string();
    }

    // Bracketed type constructor `[Int]()` or `[String: Int](minimumCapacity: 4)` vs array/dict literal.
    if s.starts_with('[')
        && let Some(close) = find_matching_delim(s, 0, b'[', b']')
    {
        let tail = s[close + 1..].trim();
        if tail.starts_with('(') {
            return format!("call({})", norm(&s[..=close]));
        }
        if tail.is_empty() {
            let inner = s[1..close].trim();
            if inner.is_empty() {
                return "Array<empty>".to_string();
            }
            if inner == ":" {
                return "Dict<empty>".to_string();
            }
            let entries = split_top_level_byte(inner, b',');
            if let Some(first) = entries.first().map(|e| e.trim()).filter(|e| !e.is_empty()) {
                let kv = split_top_level_byte(first, b':');
                if kv.len() >= 2 {
                    let k_ty = classify_swift_initializer_type(kv[0]);
                    let v_ty = classify_swift_initializer_type(kv[1]);
                    return format!("Dict({k_ty}:{v_ty})");
                }
                let elem_ty = classify_swift_initializer_type(first);
                return format!("Array({elem_ty})");
            }
        }
    }

    // Tuple literal `(1, "a")`.
    if s.starts_with('(')
        && let Some(close) = find_matching_delim(s, 0, b'(', b')')
        && close + 1 == s.len()
    {
        let parts = split_top_level_byte(&s[1..close], b',');
        if parts.len() > 1 {
            let classified: Vec<String> = parts
                .into_iter()
                .map(|part| {
                    let p = part.trim();
                    let kv = split_top_level_byte(p, b':');
                    if kv.len() == 2
                        && kv[0]
                            .trim()
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        format!(
                            "{}:{}",
                            kv[0].trim(),
                            classify_swift_initializer_type(kv[1])
                        )
                    } else {
                        classify_swift_initializer_type(p)
                    }
                })
                .collect();
            return format!("Tuple({})", classified.join(","));
        }
    }

    if s.starts_with('{') {
        return "Closure".to_string();
    }

    // Implicit enum/static member `.foo` or `.foo(arg)`
    if s.starts_with('.') {
        let head = s.split(['(', '{']).next().unwrap_or(s).trim();
        return format!("dot({})", norm(head));
    }

    // Constructor or factory call `TypeName(...)`, `Module.TypeName<T>(...)`, or `TypeName.staticMember(...)`
    if s.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase()) {
        let bytes = s.as_bytes();
        let mut idx = 0usize;
        let mut angle = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            match b {
                b'<' => angle += 1,
                b'>' if angle > 0 => angle -= 1,
                b'(' | b'{' if angle == 0 => {
                    let callee = norm(&s[..idx]);
                    if !callee.is_empty() {
                        return format!("call({callee})");
                    }
                    break;
                }
                c if angle == 0
                    && !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'?')) =>
                {
                    break;
                }
                _ => {}
            }
            idx += 1;
        }
        if idx == bytes.len() {
            return format!("member({})", norm(s));
        }
    }

    format!("expr({})", norm(s))
}

/// Extract ordered ABI-sensitive layout signatures per nominal Swift type:
/// - `struct` / `class` / `actor` instance stored properties (preserving ABI-relevant attributes
///   like `@State`/`@Binding`/`@Observable`/`@Model`/`@Published`, storage modifiers like
///   `weak`/`unowned`/`lazy`, explicit `: Type`, or classified inferred initializer type so literal
///   default value edits don't false-positive while type changes trigger a rebuild)
/// - `enum` case lists (and `indirect` modifier)
/// - non-final `class` dynamically-dispatched vtable method / initializer / subscript / property
///   headers (ignoring bodies so method body edits still hot-patch)
/// - `protocol` requirements (`witness ...`): each one is a witness-table slot in every
///   conforming type, so adding, removing or changing one changes those tables.
///
/// Comma lists (`var a: Int = 1, b: Int = 2`, `let width, height: Double`) give one entry per
/// binding. Types nested in an extension are named after the extended type (`Foo.Row`); types
/// declared inside a function, closure or accessor body are local and left out.
pub(crate) fn extract_nominal_stored_properties(source: &str) -> BTreeMap<String, Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NominalKind {
        Struct,
        Class {
            is_final: bool,
        },
        Actor,
        Enum,
        Protocol,
        /// Only a naming scope for nested types: an extension adds no stored layout.
        Extension,
    }

    fn normalize_ws(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn split_top_level_commas(s: &str) -> Vec<&str> {
        let bytes = s.as_bytes();
        let mut parts = Vec::new();
        let mut start = 0usize;
        let mut p_depth = 0usize;
        let mut angle_depth = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            match b {
                b'(' | b'[' => p_depth += 1,
                b')' | b']' => p_depth = p_depth.saturating_sub(1),
                b'<' if p_depth == 0 && opens_generic(bytes, idx) => angle_depth += 1,
                b'>' if p_depth == 0 && closes_generic(bytes, idx, angle_depth) => angle_depth -= 1,
                b',' if p_depth == 0 && angle_depth == 0 => {
                    parts.push(&s[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
        parts.push(&s[start..]);
        parts
    }

    let scrubbed = scrub_swift_for_layout_scan(source);
    let bytes = scrubbed.as_bytes();
    let mut result: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Stack of `(brace_depth_of_body, type_qualified_name, nominal_kind)`
    let mut nominal_stack: Vec<(usize, String, NominalKind)> = Vec::new();
    let mut pending_nominal: Option<(String, NominalKind, bool, Vec<String>)> = None;
    let mut brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut at_stmt_start = true;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' && paren_depth == 0 {
                at_stmt_start = true;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                brace_depth += 1;
                if let Some((name, kind, is_indirect_enum, type_attrs)) = pending_nominal.take() {
                    if kind != NominalKind::Extension {
                        let entry = result.entry(name.clone()).or_default();
                        for attr in type_attrs {
                            entry.push(format!("type_attr {attr}"));
                        }
                        if kind == NominalKind::Enum && is_indirect_enum {
                            entry.push("indirect enum".to_string());
                        }
                    }
                    nominal_stack.push((brace_depth, name, kind));
                }
                at_stmt_start = true;
                i += 1;
                continue;
            }
            b'}' => {
                if nominal_stack
                    .last()
                    .is_some_and(|(d, _, _)| *d == brace_depth)
                {
                    nominal_stack.pop();
                }
                brace_depth = brace_depth.saturating_sub(1);
                pending_nominal = None;
                at_stmt_start = true;
                i += 1;
                continue;
            }
            b';' if paren_depth == 0 => {
                pending_nominal = None;
                at_stmt_start = true;
                i += 1;
                continue;
            }
            b'(' | b'[' => {
                paren_depth += 1;
                at_stmt_start = false;
                i += 1;
                continue;
            }
            b')' | b']' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        if !at_stmt_start || paren_depth > 0 {
            i += 1;
            continue;
        }
        at_stmt_start = false;

        // Parse leading attributes (`@State`, `@Observable`, `@Published(...)`) and declaration modifiers
        let mut cursor = i;
        let mut has_static_mod = false;
        let mut has_class_mod = false;
        let mut has_final_mod = false;
        let mut has_override_mod = false;
        let mut has_indirect_mod = false;
        let mut has_mutating_mod = false;
        let mut abi_attrs: Vec<String> = Vec::new();
        let mut storage_mods: Vec<String> = Vec::new();
        let mut decl_kw: Option<&str> = None;
        while let Some((tok, next_pos)) = next_swift_token(&scrubbed, cursor) {
            if tok.starts_with('@') {
                if is_abi_relevant_prop_attr(tok) {
                    abi_attrs.push(tok.to_string());
                }
                cursor = next_pos;
                // Skip optional attribute arguments `(...)`
                let mut p = cursor;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'(' {
                    let mut d = 1usize;
                    p += 1;
                    while p < bytes.len() && d > 0 {
                        if bytes[p] == b'(' {
                            d += 1;
                        } else if bytes[p] == b')' {
                            d -= 1;
                        }
                        p += 1;
                    }
                    cursor = p;
                }
                continue;
            }
            if tok == "unowned" {
                let mut mod_str = String::from("unowned");
                cursor = next_pos;
                let mut p = cursor;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'(' {
                    let arg_start = p;
                    let mut d = 1usize;
                    p += 1;
                    while p < bytes.len() && d > 0 {
                        if bytes[p] == b'(' {
                            d += 1;
                        } else if bytes[p] == b')' {
                            d -= 1;
                        }
                        p += 1;
                    }
                    mod_str.push_str(&normalize_ws(&scrubbed[arg_start..p]));
                    cursor = p;
                }
                storage_mods.push(mod_str);
                continue;
            }
            if tok == "weak" || tok == "lazy" {
                storage_mods.push(tok.to_string());
                cursor = next_pos;
                continue;
            }
            if tok == "private"
                || tok == "fileprivate"
                || tok == "internal"
                || tok == "public"
                || tok == "package"
                || tok == "open"
            {
                cursor = next_pos;
                let mut p = cursor;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'(' {
                    let mut d = 1usize;
                    p += 1;
                    while p < bytes.len() && d > 0 {
                        if bytes[p] == b'(' {
                            d += 1;
                        } else if bytes[p] == b')' {
                            d -= 1;
                        }
                        p += 1;
                    }
                    cursor = p;
                }
                continue;
            }
            if tok == "final" {
                has_final_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "override" {
                has_override_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "indirect" {
                has_indirect_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "mutating" {
                has_mutating_mod = true;
                cursor = next_pos;
                continue;
            }
            if matches!(
                tok,
                "nonisolated"
                    | "convenience"
                    | "required"
                    | "nonmutating"
                    | "distributed"
                    | "borrowing"
                    | "consuming"
            ) {
                cursor = next_pos;
                continue;
            }
            if tok == "static" {
                has_static_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "class" {
                // Distinguish `class Foo` from `class var x` / `class func f` / `class subscript`
                if let Some((after_cls, _)) = next_swift_token(&scrubbed, next_pos)
                    && matches!(
                        after_cls,
                        "var" | "let" | "func" | "override" | "final" | "subscript"
                    )
                {
                    has_class_mod = true;
                    cursor = next_pos;
                    continue;
                }
                decl_kw = Some("class");
                cursor = next_pos;
                break;
            }
            if matches!(
                tok,
                "struct"
                    | "actor"
                    | "extension"
                    | "enum"
                    | "protocol"
                    | "let"
                    | "var"
                    | "func"
                    | "init"
                    | "subscript"
                    | "case"
                    | "associatedtype"
            ) {
                decl_kw = Some(tok);
                cursor = next_pos;
                break;
            }
            break;
        }

        // Only declarations at file scope or directly in a type (or extension) body count: a type
        // declared in a function, closure or accessor body is local to it.
        let at_type_scope = nominal_stack
            .last()
            .map_or(brace_depth == 0, |(d, _, _)| *d == brace_depth);
        let scope_kind = nominal_stack.last().map(|(_, _, k)| *k);
        match decl_kw {
            Some(kw @ ("struct" | "class" | "actor" | "enum" | "protocol" | "extension")) => {
                if at_type_scope
                    && let Some((first_name, mut after_name)) = next_swift_token(&scrubbed, cursor)
                    && is_name_token(first_name)
                {
                    // `extension Outer.Inner` names the nested type: its types are `Outer.Inner.Row`.
                    let mut type_name = first_name.to_string();
                    while kw == "extension" && bytes.get(after_name) == Some(&b'.') {
                        match next_swift_token(&scrubbed, after_name + 1) {
                            Some((part, next)) if is_name_token(part) => {
                                type_name.push('.');
                                type_name.push_str(part);
                                after_name = next;
                            }
                            _ => break,
                        }
                    }
                    let qual = if let Some((_, parent_name, _)) = nominal_stack.last() {
                        format!("{parent_name}.{type_name}")
                    } else {
                        type_name
                    };
                    let kind = match kw {
                        "struct" => NominalKind::Struct,
                        "class" => NominalKind::Class {
                            is_final: has_final_mod,
                        },
                        "actor" => NominalKind::Actor,
                        "enum" => NominalKind::Enum,
                        "protocol" => NominalKind::Protocol,
                        "extension" => NominalKind::Extension,
                        _ => unreachable!(),
                    };
                    let type_attrs: Vec<String> = abi_attrs
                        .into_iter()
                        .filter(|a| is_abi_relevant_type_attr(a))
                        .collect();
                    pending_nominal =
                        Some((qual, kind, kw == "enum" && has_indirect_mod, type_attrs));
                    i = after_name;
                    continue;
                }
            }
            Some("associatedtype") => {
                if at_type_scope && scope_kind == Some(NominalKind::Protocol) {
                    let (_, nom_name, _) = nominal_stack.last().cloned().unwrap();
                    let end = statement_end(bytes, cursor, false);
                    let norm = normalize_ws(&scrubbed[cursor..end]);
                    result
                        .entry(nom_name)
                        .or_default()
                        .push(format!("witness associatedtype {norm}"));
                }
            }
            Some("case") => {
                if let Some((nom_depth, nom_name, NominalKind::Enum)) =
                    nominal_stack.last().cloned()
                    && brace_depth == nom_depth
                {
                    let mut scan = cursor;
                    let mut p_depth = 0usize;
                    let mut angle_depth = 0usize;
                    while scan < bytes.len() {
                        match bytes[scan] {
                            b'(' | b'[' => p_depth += 1,
                            b')' | b']' => p_depth = p_depth.saturating_sub(1),
                            b'<' if p_depth == 0 && opens_generic(bytes, scan) => angle_depth += 1,
                            b'>' if p_depth == 0 && closes_generic(bytes, scan, angle_depth) => {
                                angle_depth -= 1
                            }
                            b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => break,
                            _ => {}
                        }
                        scan += 1;
                    }
                    let raw_cases = scrubbed[cursor..scan].trim();
                    let prefix = if has_indirect_mod {
                        "indirect case"
                    } else {
                        "case"
                    };
                    for part in split_top_level_commas(raw_cases) {
                        let norm = normalize_ws(part);
                        if !norm.is_empty() {
                            result
                                .entry(nom_name.clone())
                                .or_default()
                                .push(format!("{prefix} {norm}"));
                        }
                    }
                }
            }
            Some("let" | "var") if at_type_scope && scope_kind == Some(NominalKind::Protocol) => {
                // `var name: Type { get set }`: the accessors are part of the requirement.
                let (_, nom_name, _) = nominal_stack.last().cloned().unwrap();
                let header_end = statement_end(bytes, cursor, true);
                let mut sig = normalize_ws(&scrubbed[cursor..header_end]);
                if bytes.get(header_end) == Some(&b'{')
                    && let Some(close) = find_matching_delim(&scrubbed, header_end, b'{', b'}')
                {
                    sig.push(' ');
                    sig.push_str(&normalize_ws(&scrubbed[header_end..=close]));
                }
                let stat = if has_static_mod || has_class_mod {
                    "static "
                } else {
                    ""
                };
                result
                    .entry(nom_name)
                    .or_default()
                    .push(format!("witness {stat}{} {sig}", decl_kw.unwrap()));
            }
            Some("let" | "var") => {
                let kw = decl_kw.unwrap();
                if let Some((nom_depth, nom_name, nom_kind)) = nominal_stack.last().cloned()
                    && brace_depth == nom_depth
                    && nom_kind != NominalKind::Extension
                    && let Some((prop_name, mut scan)) = next_swift_token(&scrubbed, cursor)
                    && is_name_token(prop_name)
                {
                    // Scan until statement end (`\n` at depth 0, `;`, `{`, or `}`)
                    let header_start = scan;
                    let mut saw_eq = false;
                    let mut p_depth = 0usize;
                    let mut angle_depth = 0usize;
                    let mut header_end = scan;
                    let mut open_brace_pos: Option<usize> = None;
                    while scan < bytes.len() {
                        let c = bytes[scan];
                        match c {
                            b'(' | b'[' => p_depth += 1,
                            b')' | b']' => p_depth = p_depth.saturating_sub(1),
                            b'<' if p_depth == 0 && opens_generic(bytes, scan) => angle_depth += 1,
                            b'>' if p_depth == 0 && closes_generic(bytes, scan, angle_depth) => {
                                angle_depth -= 1
                            }
                            b'=' if p_depth == 0 && angle_depth == 0 => {
                                saw_eq = true;
                            }
                            b'{' if p_depth == 0 && angle_depth == 0 => {
                                header_end = scan;
                                open_brace_pos = Some(scan);
                                break;
                            }
                            b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => {
                                header_end = scan;
                                break;
                            }
                            _ => {}
                        }
                        scan += 1;
                        header_end = scan;
                    }
                    let is_observer_brace = open_brace_pos.is_some_and(|bp| {
                        matches!(
                            next_swift_token(&scrubbed, bp + 1).map(|(t, _)| t),
                            Some("willSet" | "didSet")
                        )
                    });
                    let is_stored = match open_brace_pos {
                        None => true,
                        Some(_) if kw == "let" || saw_eq => true,
                        Some(_) => is_observer_brace,
                    };
                    let raw_hdr = scrubbed[header_start..header_end].trim();
                    let type_part = normalize_ws(raw_hdr.split('=').next().unwrap_or(""));

                    // `var a: Int = 1, b: Int = 2` / `let width, height: Double`: one entry each.
                    let bindings = if open_brace_pos.is_none() {
                        split_top_level_byte(&scrubbed[cursor..header_end], b',')
                    } else {
                        Vec::new()
                    };
                    if !has_static_mod
                        && !has_class_mod
                        && nom_kind != NominalKind::Enum
                        && is_stored
                    {
                        let mut sig_prefix = String::new();
                        for attr in &abi_attrs {
                            sig_prefix.push_str(attr);
                            sig_prefix.push(' ');
                        }
                        for sm in &storage_mods {
                            sig_prefix.push_str(sm);
                            sig_prefix.push(' ');
                        }
                        if bindings.len() > 1 {
                            let entry = result.entry(nom_name).or_default();
                            for sig in binding_list_signatures(&bindings) {
                                entry.push(format!("{sig_prefix}{kw} {sig}"));
                            }
                        } else if type_part.starts_with(':') {
                            result
                                .entry(nom_name)
                                .or_default()
                                .push(format!("{sig_prefix}{kw} {prop_name}{type_part}"));
                        } else {
                            // No explicit `: Type` annotation — classify the inferred
                            // initializer type so literal default changes don't
                            // false-positive while type changes trigger a rebuild.
                            let mut init_end = header_end;
                            if let Some(bp) = open_brace_pos
                                && saw_eq
                                && !is_observer_brace
                            {
                                let mut b_scan = bp;
                                let mut b_depth = 0usize;
                                let mut p2 = 0usize;
                                while b_scan < bytes.len() {
                                    match bytes[b_scan] {
                                        b'{' => b_depth += 1,
                                        b'}' => {
                                            b_depth = b_depth.saturating_sub(1);
                                        }
                                        b'(' | b'[' => p2 += 1,
                                        b')' | b']' => {
                                            p2 = p2.saturating_sub(1);
                                        }
                                        b'\n' | b';' if b_depth == 0 && p2 == 0 => {
                                            break;
                                        }
                                        _ => {}
                                    }
                                    b_scan += 1;
                                }
                                init_end = b_scan;
                            }
                            let inferred_ty = classify_swift_initializer_type(
                                scrubbed[header_start..init_end].trim(),
                            );
                            result.entry(nom_name).or_default().push(format!(
                                "{sig_prefix}{kw} {prop_name} :inferred({inferred_ty})"
                            ));
                        }
                    } else if matches!(nom_kind, NominalKind::Class { is_final: false })
                        && !has_static_mod
                        && !has_final_mod
                        && (!is_stored || has_class_mod)
                    {
                        let mut prefix = String::new();
                        if has_class_mod {
                            prefix.push_str("class ");
                        }
                        if has_override_mod {
                            prefix.push_str("override ");
                        }
                        result
                            .entry(nom_name)
                            .or_default()
                            .push(format!("vtable {prefix}{kw} {prop_name}{type_part}"));
                    }
                }
            }
            Some(kw @ ("func" | "init" | "subscript"))
                if at_type_scope && scope_kind == Some(NominalKind::Protocol) =>
            {
                let (_, nom_name, _) = nominal_stack.last().cloned().unwrap();
                let end = statement_end(bytes, cursor, true);
                let mut sig = normalize_ws(&scrubbed[cursor..end]);
                // A subscript's `{ get set }` is part of the requirement.
                if kw == "subscript"
                    && bytes.get(end) == Some(&b'{')
                    && let Some(close) = find_matching_delim(&scrubbed, end, b'{', b'}')
                {
                    sig.push(' ');
                    sig.push_str(&normalize_ws(&scrubbed[end..=close]));
                }
                let mut prefix = String::new();
                if has_static_mod || has_class_mod {
                    prefix.push_str("static ");
                }
                if has_mutating_mod {
                    prefix.push_str("mutating ");
                }
                result
                    .entry(nom_name)
                    .or_default()
                    .push(format!("witness {prefix}{kw} {sig}"));
            }
            Some(kw @ ("func" | "init" | "subscript")) => {
                if let Some((nom_depth, nom_name, NominalKind::Class { is_final: false })) =
                    nominal_stack.last().cloned()
                    && brace_depth == nom_depth
                    && !has_final_mod
                    && !has_static_mod
                {
                    let mut scan = cursor;
                    let mut p_depth = 0usize;
                    let mut angle_depth = 0usize;
                    while scan < bytes.len() {
                        match bytes[scan] {
                            b'(' | b'[' => p_depth += 1,
                            b')' | b']' => p_depth = p_depth.saturating_sub(1),
                            b'<' if p_depth == 0 && opens_generic(bytes, scan) => angle_depth += 1,
                            b'>' if p_depth == 0 && closes_generic(bytes, scan, angle_depth) => {
                                angle_depth -= 1
                            }
                            b'{' | b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => {
                                break;
                            }
                            _ => {}
                        }
                        scan += 1;
                    }
                    let norm_sig = normalize_ws(&scrubbed[cursor..scan]);
                    if !norm_sig.is_empty() {
                        let mut prefix = String::new();
                        if has_class_mod {
                            prefix.push_str("class ");
                        }
                        if has_override_mod {
                            prefix.push_str("override ");
                        }
                        result
                            .entry(nom_name)
                            .or_default()
                            .push(format!("vtable {prefix}{kw} {norm_sig}"));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    result
}

/// End of the declaration header that starts at `from`: the first `\n`, `;` or `}` outside
/// parentheses, brackets and angle brackets, or a `{` there when `stop_at_brace`.
fn statement_end(bytes: &[u8], from: usize, stop_at_brace: bool) -> usize {
    let mut scan = from;
    let mut p_depth = 0usize;
    let mut angle_depth = 0usize;
    while scan < bytes.len() {
        match bytes[scan] {
            b'(' | b'[' => p_depth += 1,
            b')' | b']' => p_depth = p_depth.saturating_sub(1),
            b'<' if p_depth == 0 && opens_generic(bytes, scan) => angle_depth += 1,
            b'>' if p_depth == 0 && closes_generic(bytes, scan, angle_depth) => angle_depth -= 1,
            b'{' if stop_at_brace && p_depth == 0 && angle_depth == 0 => break,
            b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => break,
            _ => {}
        }
        scan += 1;
    }
    scan
}

/// `name: Type` for each binding of a comma list. A binding with neither a type nor an
/// initializer takes the type of the next annotated one (`let width, height: Double`); one with
/// only an initializer gets the classified inferred type, as a single binding does.
fn binding_list_signatures(bindings: &[&str]) -> Vec<String> {
    struct Binding {
        name: String,
        ty: Option<String>,
        init: Option<String>,
    }
    let parsed: Vec<Binding> = bindings
        .iter()
        .filter_map(|raw| {
            let raw = raw.trim();
            let (name, rest) = next_swift_token(raw, 0)?;
            let rest = raw[rest..].trim();
            let mut halves = split_top_level_byte(rest, b'=').into_iter();
            let head = halves.next().unwrap_or("").trim();
            let init: Vec<&str> = halves.collect();
            let ty = head
                .strip_prefix(':')
                .map(|ty| ty.split_whitespace().collect::<Vec<_>>().join(" "))
                .filter(|ty| !ty.is_empty());
            let init = (!init.is_empty()).then(|| init.join("=").trim().to_string());
            Some(Binding {
                name: name.to_string(),
                ty,
                init,
            })
        })
        .collect();
    let mut out = vec![String::new(); parsed.len()];
    let mut shared: Option<String> = None;
    for (idx, b) in parsed.iter().enumerate().rev() {
        if b.ty.is_some() {
            shared = b.ty.clone();
        }
        out[idx] = match (&b.ty, &b.init, &shared) {
            (Some(ty), _, _) => format!("{}: {ty}", b.name),
            (None, Some(init), _) => format!(
                "{} :inferred({})",
                b.name,
                classify_swift_initializer_type(&format!("= {init}"))
            ),
            (None, None, Some(ty)) => format!("{}: {ty}", b.name),
            (None, None, None) => b.name.clone(),
        };
    }
    out
}

/// The one layout rule for hot patches, shared with `xcloom-canvas` (attached to the index
/// because the index records these signatures per file in `stored_props_by_file`).
impl DirectHotIndex {
    /// Layout signatures per nominal type of a Swift source: stored properties, enum cases,
    /// non-final class vtable entries and protocol requirements.
    pub fn swift_layout_signatures(source: &str) -> BTreeMap<String, Vec<String>> {
        extract_nominal_stored_properties(source)
    }

    /// Types whose layout differs between `old` and `new`. Only types present in both are
    /// compared: a type new in `new` has no instances or witness tables in the running app yet,
    /// so adding one to an existing file still hot-patches.
    pub fn changed_layout_types(
        old: &BTreeMap<String, Vec<String>>,
        new: &BTreeMap<String, Vec<String>>,
    ) -> Vec<String> {
        check_layouts(Some(old), &BTreeMap::new(), new).changed
    }
}

/// What a patched file's types do to the running app's layouts.
#[derive(Debug, Default, PartialEq)]
pub(super) struct LayoutCheck {
    /// Types the running app already has whose layout changed: a full rebuild is needed.
    pub(super) changed: Vec<String>,
    /// Types the running app does not have yet, with their first layout.
    pub(super) new_types: HotPropsMap,
}

/// A type is checked against its baseline in the same file, else against the same name in
/// any other file of the target (it moved), and it is new when neither has it. A name defined
/// in several files matches when any of their layouts does.
pub(super) fn check_layouts(
    same_file: Option<&HotPropsMap>,
    target: &BTreeMap<&str, Vec<&Vec<String>>>,
    current: &HotPropsMap,
) -> LayoutCheck {
    let mut out = LayoutCheck::default();
    for (ty, sig) in current {
        if let Some(base) = same_file.and_then(|m| m.get(ty)) {
            if base != sig {
                out.changed.push(ty.clone());
            }
        } else if let Some(candidates) = target.get(ty.as_str()) {
            if !candidates.contains(&sig) {
                out.changed.push(ty.clone());
            }
        } else {
            out.new_types.insert(ty.clone(), sig.clone());
        }
    }
    out
}

/// Every type's baseline layout across a target's files, by type name.
pub(super) fn target_layouts(entry: &DirectHotTargetEntry) -> BTreeMap<&str, Vec<&Vec<String>>> {
    let mut by_type: BTreeMap<&str, Vec<&Vec<String>>> = BTreeMap::new();
    for props in entry.stored_props_by_file.values() {
        for (ty, sig) in props {
            by_type.entry(ty.as_str()).or_default().push(sig);
        }
    }
    by_type
}

#[cfg(test)]
#[path = "hot_layout_tests.rs"]
mod tests;
