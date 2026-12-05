mod body_guard;
mod rewrite;
mod safety;
mod swift_layout;
#[cfg(test)]
mod tests;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::ops::Range;

pub use rewrite::{
    format_xcloom_source_tag, parse_xcloom_source_tag, rewrite_swiftui_opaque_bodies,
    rewrite_swiftui_opaque_bodies_with_source_tags, stage_swift_with_dev_source_tags,
    stage_swift_with_opaque_body_erasure, SourceTagSite, SourceTaggedBodyRewrite,
    XCLOOM_SOURCE_TAG_PREFIX,
};
pub use safety::classify_branch_switch_gear;

/// Result of transforming SwiftUI `var body: some View` getters into fixed-size `AnyView` thunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueBodyRewrite {
    pub rewritten_source: String,
    pub rewritten_count: usize,
    /// Original byte spans (`some View` .. matching `}`) that were rewritten.
    pub rewritten_ranges: Vec<Range<usize>>,
}

/// How a running `.dev` shell can move to a branch. There are exactly two gears.
///
/// Wire form (`#[serde(tag = "gear")]`): `{"gear": "in_process_dylib"}` or
/// `{"gear": "incremental_ota", "reasons": [..], "changed_types": [..]}`. The device agent
/// switches in process only on an explicit `in_process_dylib`; anything else is a cold switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "gear", rename_all = "snake_case")]
pub enum SwitchGear {
    /// The branch `.dylib` is loaded into the running process and its Swift dynamic
    /// replacements and `XCLoomBranchPatch_*` Objective-C classes are rebound. Only Swift
    /// function, initializer and accessor bodies may differ, and none of them may belong to a
    /// declaration with an opaque `some` result type.
    InProcessDylib,
    /// Everything else: the app must be rebuilt, installed (OTA on a device) and relaunched.
    /// `reasons` lists every change that ruled out the in-process gear; `changed_types` lists
    /// nominal types whose stored layout or declaration skeleton changed.
    ///
    /// `module_shadow` is accepted as an alias so manifests written before the gear was removed
    /// still parse; they parse as this cold gear.
    #[serde(alias = "module_shadow")]
    IncrementalOta {
        #[serde(default)]
        reasons: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        changed_types: Vec<String>,
    },
}

impl SwitchGear {
    /// Wire name of the gear, as sent to the device in `switch_gear`.
    pub fn wire_name(&self) -> &'static str {
        match self {
            SwitchGear::InProcessDylib => "in_process_dylib",
            SwitchGear::IncrementalOta { .. } => "incremental_ota",
        }
    }
}

/// Full safety decision for switching a running 5G `.dev` shell to a target branch, including
/// explicit cold-relaunch / OTA fallback flags when stored-property layout or entitlements change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchSwitchSafety {
    pub switch_gear: SwitchGear,
    pub in_process_safe: bool,
    pub needs_cold_relaunch: bool,
    pub needs_full_ota: bool,
    #[serde(default)]
    pub changed_layout_types: Vec<String>,
    #[serde(default)]
    pub ota_reasons: Vec<String>,
    #[serde(default)]
    pub fallback_reasons: Vec<String>,
}

/// Classify a branch diff and compute explicit `.dev` shell fallback flags (`needs_full_ota`,
/// `needs_cold_relaunch`) for stored-property layout, entitlement, capability, and extension diffs.
pub fn evaluate_branch_switch_safety(diffs: &[BranchFileDiff]) -> BranchSwitchSafety {
    let switch_gear = classify_branch_switch_gear(diffs);
    match &switch_gear {
        SwitchGear::InProcessDylib => BranchSwitchSafety {
            switch_gear,
            in_process_safe: true,
            needs_cold_relaunch: false,
            needs_full_ota: false,
            changed_layout_types: Vec::new(),
            ota_reasons: Vec::new(),
            fallback_reasons: Vec::new(),
        },
        SwitchGear::IncrementalOta {
            reasons,
            changed_types,
        } => BranchSwitchSafety {
            switch_gear: switch_gear.clone(),
            in_process_safe: false,
            needs_cold_relaunch: true,
            needs_full_ota: true,
            changed_layout_types: changed_types.clone(),
            ota_reasons: reasons.clone(),
            fallback_reasons: reasons.clone(),
        },
    }
}

/// Prefix marking binary (non-UTF-8 or NUL-containing) file content digests inside `BranchFileDiff`.
pub const BINARY_CONTENT_PREFIX: &str = "\0xcloom-binary:sha256:";

/// File-level diff entry between a baseline commit and a target branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchFileDiff {
    pub path: String,
    pub base_contents: Option<String>,
    pub branch_contents: Option<String>,
    /// Optional extension target identifier (for example `"OrderLiveActivity.appex"`).
    #[serde(default)]
    pub target_extension: Option<String>,
}

impl BranchFileDiff {
    /// Construct a `BranchFileDiff` from raw file bytes, encoding non-UTF-8 / NUL-containing
    /// binary files as deterministic SHA-256 digests so binary asset changes are never dropped.
    pub fn from_bytes(
        path: String,
        base_bytes: Option<&[u8]>,
        branch_bytes: Option<&[u8]>,
        target_extension: Option<String>,
    ) -> Self {
        let encode = |opt: Option<&[u8]>| -> Option<String> {
            opt.map(|bytes| match std::str::from_utf8(bytes) {
                Ok(text) if !bytes.contains(&0) => text.to_string(),
                _ => format!(
                    "{BINARY_CONTENT_PREFIX}{}",
                    crate::bundle_store::sha256_hex(bytes)
                ),
            })
        };
        Self {
            path,
            base_contents: encode(base_bytes),
            branch_contents: encode(branch_bytes),
            target_extension,
        }
    }
}

pub(super) fn is_binary_content(content: &str) -> bool {
    content.starts_with(BINARY_CONTENT_PREFIX) || content.as_bytes().contains(&0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TokenKind {
    Ident(String),
    StringLit,
    NumberLit,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Colon,
    Semicolon,
    Comma,
    Dot,
    Eq,
    At,
    Hash,
    Arrow,
    Other(char),
}

#[derive(Debug, Clone)]
pub(super) struct Token {
    pub(super) kind: TokenKind,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) had_newline_before: bool,
}

/// Lex Swift source into code tokens while skipping line comments, arbitrarily nested block
/// comments, and regular/multiline/raw string literals (including `\(...)` interpolations).
pub(super) fn lex_swift(src: &str) -> Result<Vec<Token>> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut saw_newline = true;

    while i < len {
        let b = bytes[i];

        // Whitespace
        if b.is_ascii_whitespace() {
            if b == b'\n' || b == b'\r' {
                saw_newline = true;
            }
            i += 1;
            continue;
        }

        // Line comment `// ...`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment `/* ... /* ... */ ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    saw_newline = true;
                }
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                bail!("unterminated Swift block comment at byte offset {start}");
            }
            continue;
        }

        // Raw string literal `#"..."#` / `#"""..."""#`
        if b == b'#' {
            let hash_start = i;
            let mut hashes = 0usize;
            while i < len && bytes[i] == b'#' {
                hashes += 1;
                i += 1;
            }
            if i < len && bytes[i] == b'"' {
                let end = scan_swift_string(bytes, i, hashes)?;
                tokens.push(Token {
                    kind: TokenKind::StringLit,
                    start: hash_start,
                    end,
                    had_newline_before: saw_newline,
                });
                saw_newline = false;
                i = end;
                continue;
            }
            // Not a raw string; emit `#` tokens individually.
            for k in 0..hashes {
                tokens.push(Token {
                    kind: TokenKind::Hash,
                    start: hash_start + k,
                    end: hash_start + k + 1,
                    had_newline_before: saw_newline && k == 0,
                });
            }
            saw_newline = false;
            continue;
        }

        // Standard or multiline string literal `"..."` / `"""..."""`
        if b == b'"' {
            let start = i;
            let end = scan_swift_string(bytes, i, 0)?;
            tokens.push(Token {
                kind: TokenKind::StringLit,
                start,
                end,
                had_newline_before: saw_newline,
            });
            saw_newline = false;
            i = end;
            continue;
        }

        // Backtick-escaped identifier `` `var` ``
        if b == b'`' {
            let start = i;
            i += 1;
            while i < len && bytes[i] != b'`' && bytes[i] != b'\n' {
                i += 1;
            }
            if i < len && bytes[i] == b'`' {
                let ident = src[start + 1..i].to_string();
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Ident(ident),
                    start,
                    end: i,
                    had_newline_before: saw_newline,
                });
                saw_newline = false;
                continue;
            }
            bail!("unterminated backtick identifier in Swift source at byte offset {start}");
        }

        // Identifier (ASCII or UTF-8 non-ASCII identifier char)
        if is_ident_start(src, i) {
            let start = i;
            while i < len && is_ident_continue(src, i) {
                let ch = src[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
            tokens.push(Token {
                kind: TokenKind::Ident(src[start..i].to_string()),
                start,
                end: i,
                had_newline_before: saw_newline,
            });
            saw_newline = false;
            continue;
        }

        // Numeric literal
        if b.is_ascii_digit() {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || (bytes[i] == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit()))
            {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::NumberLit,
                start,
                end: i,
                had_newline_before: saw_newline,
            });
            saw_newline = false;
            continue;
        }

        // Arrow `->`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'>' {
            tokens.push(Token {
                kind: TokenKind::Arrow,
                start: i,
                end: i + 2,
                had_newline_before: saw_newline,
            });
            saw_newline = false;
            i += 2;
            continue;
        }

        // Single-byte punctuation
        let ch = src[i..].chars().next().unwrap();
        let next = i + ch.len_utf8();
        let kind = match ch {
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            '<' => TokenKind::LAngle,
            '>' => TokenKind::RAngle,
            ':' => TokenKind::Colon,
            ';' => TokenKind::Semicolon,
            ',' => TokenKind::Comma,
            '.' => TokenKind::Dot,
            '=' => TokenKind::Eq,
            '@' => TokenKind::At,
            '#' => TokenKind::Hash,
            other => TokenKind::Other(other),
        };
        tokens.push(Token {
            kind,
            start: i,
            end: next,
            had_newline_before: saw_newline,
        });
        saw_newline = false;
        i = next;
    }

    Ok(tokens)
}

fn is_ident_start(src: &str, byte_idx: usize) -> bool {
    let Some(ch) = src[byte_idx..].chars().next() else {
        return false;
    };
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_continue(src: &str, byte_idx: usize) -> bool {
    let Some(ch) = src[byte_idx..].chars().next() else {
        return false;
    };
    ch == '_' || ch == '$' || ch.is_alphanumeric()
}

/// Scan a Swift regular, multiline, or raw string starting at the opening `"` byte offset.
/// Handles backslash escapes and recursive `\(` ... `)` / `\#(` ... `)` string interpolations.
fn scan_swift_string(bytes: &[u8], quote_pos: usize, raw_hashes: usize) -> Result<usize> {
    let len = bytes.len();
    let multiline = quote_pos + 2 < len
        && bytes[quote_pos] == b'"'
        && bytes[quote_pos + 1] == b'"'
        && bytes[quote_pos + 2] == b'"';
    let mut i = if multiline {
        quote_pos + 3
    } else {
        quote_pos + 1
    };

    while i < len {
        // Check escape or interpolation: `\` followed by `raw_hashes` `#` characters.
        if bytes[i] == b'\\' {
            let mut h = 0usize;
            while h < raw_hashes && i + 1 + h < len && bytes[i + 1 + h] == b'#' {
                h += 1;
            }
            if h == raw_hashes {
                let after = i + 1 + raw_hashes;
                if after < len && bytes[after] == b'(' {
                    i = scan_interpolation_parens(bytes, after)?;
                    continue;
                }
                if after < len {
                    i = after + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        // Check closing delimiter.
        if multiline {
            if i + 2 < len
                && bytes[i] == b'"'
                && bytes[i + 1] == b'"'
                && bytes[i + 2] == b'"'
                && has_n_hashes(bytes, i + 3, raw_hashes)
            {
                return Ok(i + 3 + raw_hashes);
            }
        } else if bytes[i] == b'"' && has_n_hashes(bytes, i + 1, raw_hashes) {
            return Ok(i + 1 + raw_hashes);
        }

        i += 1;
    }

    bail!("unterminated Swift string literal starting at byte offset {quote_pos}")
}

fn has_n_hashes(bytes: &[u8], start: usize, n: usize) -> bool {
    if start + n > bytes.len() {
        return false;
    }
    bytes[start..start + n].iter().all(|&b| b == b'#')
}

/// Scan a balanced `(...)` string interpolation expression starting at `(`.
fn scan_interpolation_parens(bytes: &[u8], open_paren: usize) -> Result<usize> {
    let len = bytes.len();
    let mut i = open_paren + 1;
    let mut depth = 1usize;

    while i < len && depth > 0 {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut cdepth = 1usize;
            while i < len && cdepth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    cdepth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    cdepth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if cdepth != 0 {
                bail!("unterminated block comment inside Swift string interpolation");
            }
            continue;
        }
        if b == b'#' {
            let mut hashes = 0usize;
            let mut j = i;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                i = scan_swift_string(bytes, j, hashes)?;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            i = scan_swift_string(bytes, i, 0)?;
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
        }
        i += 1;
    }

    if depth != 0 {
        bail!("unterminated Swift string interpolation starting at byte offset {open_paren}");
    }
    Ok(i)
}

pub(super) fn find_matching_brace(tokens: &[Token], open_idx: usize) -> Option<usize> {
    if !matches!(
        tokens.get(open_idx).map(|t| &t.kind),
        Some(TokenKind::LBrace)
    ) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn find_matching_delim(
    tokens: &[Token],
    open_idx: usize,
    open_kind: &TokenKind,
    close_kind: &TokenKind,
) -> Option<usize> {
    if tokens.get(open_idx).map(|t| &t.kind) != Some(open_kind) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if &tok.kind == open_kind {
            depth += 1;
        } else if &tok.kind == close_kind {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

pub(super) fn validate_balanced_braces(tokens: &[Token]) -> Result<()> {
    let mut depth: isize = 0;
    for tok in tokens {
        match tok.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => {
                depth -= 1;
                if depth < 0 {
                    bail!("unmatched '}}' at byte offset {}", tok.start);
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        bail!("unbalanced braces in Swift source ({depth} unclosed '{{')");
    }
    Ok(())
}

pub(super) fn skip_attributes_and_modifiers(tokens: &[Token], mut idx: usize) -> usize {
    let len = tokens.len();
    while idx < len {
        match &tokens[idx].kind {
            TokenKind::At => {
                idx += 1;
                if idx < len && matches!(tokens[idx].kind, TokenKind::Ident(_)) {
                    idx += 1;
                    // Attribute path like `@SwiftUI.ViewBuilder`
                    while idx + 1 < len
                        && matches!(tokens[idx].kind, TokenKind::Dot)
                        && matches!(tokens[idx + 1].kind, TokenKind::Ident(_))
                    {
                        idx += 2;
                    }
                    // Optional attribute arguments `(...)`
                    if idx < len
                        && matches!(tokens[idx].kind, TokenKind::LParen)
                        && let Some(close) =
                            find_matching_delim(tokens, idx, &TokenKind::LParen, &TokenKind::RParen)
                    {
                        idx = close + 1;
                    }
                }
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
                        | "nonisolated"
                        | "mutating"
                        | "nonmutating"
                        | "override"
                        | "final"
                        | "indirect"
                ) =>
            {
                idx += 1;
                // Handle `private(set)`
                if idx < len
                    && matches!(tokens[idx].kind, TokenKind::LParen)
                    && let Some(close) =
                        find_matching_delim(tokens, idx, &TokenKind::LParen, &TokenKind::RParen)
                {
                    idx = close + 1;
                }
            }
            _ => break,
        }
    }
    idx
}

pub(super) fn validate_balanced_delimiters(tokens: &[Token]) -> Result<()> {
    validate_balanced_braces(tokens)?;
    let mut paren_depth: isize = 0;
    let mut bracket_depth: isize = 0;
    for tok in tokens {
        match tok.kind {
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    bail!("unmatched ')' at byte offset {}", tok.start);
                }
            }
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    bail!("unmatched ']' at byte offset {}", tok.start);
                }
            }
            _ => {}
        }
    }
    if paren_depth != 0 {
        bail!("unbalanced parentheses in Swift source ({paren_depth} unclosed '(')");
    }
    if bracket_depth != 0 {
        bail!("unbalanced brackets in Swift source ({bracket_depth} unclosed '[')");
    }
    Ok(())
}
