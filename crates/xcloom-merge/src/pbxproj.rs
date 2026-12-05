//! Lossless OpenStep `.pbxproj` lexer, parser, typed graph helper layer,
//! and deterministic Xcode-compatible serializer.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

/// Default UTF-8 header emitted at the top of Xcode `.pbxproj` files.
pub const DEFAULT_UTF8_HEADER: &str = "// !$*UTF8*$!";

/// Error returned while lexing or parsing an OpenStep `.pbxproj` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbxParseError {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl PbxParseError {
    pub fn new(line: usize, col: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            col,
            message: message.into(),
        }
    }
}

impl fmt::Display for PbxParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pbxproj parse error at {}:{}: {}",
            self.line, self.col, self.message
        )
    }
}

impl std::error::Error for PbxParseError {}

/// Single item inside an OpenStep array `( ... )`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArrayItem {
    pub value: PbxValue,
    pub comment: Option<String>,
}

impl ArrayItem {
    pub fn string(value: impl Into<String>, comment: Option<String>) -> Self {
        Self {
            value: PbxValue::String(value.into()),
            comment,
        }
    }

    pub fn new(value: PbxValue, comment: Option<String>) -> Self {
        Self { value, comment }
    }
}

/// Key-value pair inside an OpenStep dictionary `{ key = value; }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictEntry {
    pub key: String,
    pub key_comment: Option<String>,
    pub value: PbxValue,
    pub value_comment: Option<String>,
}

impl DictEntry {
    pub fn new(key: impl Into<String>, value: PbxValue) -> Self {
        Self {
            key: key.into(),
            key_comment: None,
            value,
            value_comment: None,
        }
    }

    pub fn string(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(key, PbxValue::String(value.into()))
    }

    pub fn with_comments(
        key: impl Into<String>,
        key_comment: Option<String>,
        value: PbxValue,
        value_comment: Option<String>,
    ) -> Self {
        Self {
            key: key.into(),
            key_comment,
            value,
            value_comment,
        }
    }
}

/// Lossless OpenStep property list value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PbxValue {
    String(String),
    Data(Vec<u8>),
    Array(Vec<ArrayItem>),
    Dict(Vec<DictEntry>),
}

impl PbxValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PbxValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            PbxValue::Data(d) => Some(d.as_slice()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[ArrayItem]> {
        match self {
            PbxValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ArrayItem>> {
        match self {
            PbxValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[DictEntry]> {
        match self {
            PbxValue::Dict(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict_mut(&mut self) -> Option<&mut Vec<DictEntry>> {
        match self {
            PbxValue::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&PbxValue> {
        self.as_dict()?
            .iter()
            .find(|e| e.key == key)
            .map(|e| &e.value)
    }

    pub fn get_entry(&self, key: &str) -> Option<&DictEntry> {
        self.as_dict()?.iter().find(|e| e.key == key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    pub fn get_string_list(&self, key: &str) -> Vec<String> {
        self.get(key)
            .and_then(PbxValue::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.value.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Compares two values structurally, ignoring inline comments and dictionary key ordering.
    pub fn structurally_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (PbxValue::String(a), PbxValue::String(b)) => a == b,
            (PbxValue::Data(a), PbxValue::Data(b)) => a == b,
            (PbxValue::Array(a), PbxValue::Array(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| x.value.structurally_eq(&y.value))
            }
            (PbxValue::Dict(a), PbxValue::Dict(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                let mut map_a: HashMap<&str, &PbxValue> = HashMap::with_capacity(a.len());
                for entry in a {
                    map_a.insert(entry.key.as_str(), &entry.value);
                }
                if map_a.len() != a.len() {
                    // Fallback when duplicate keys exist in raw input
                    let mut sorted_a: Vec<(&str, &PbxValue)> =
                        a.iter().map(|e| (e.key.as_str(), &e.value)).collect();
                    let mut sorted_b: Vec<(&str, &PbxValue)> =
                        b.iter().map(|e| (e.key.as_str(), &e.value)).collect();
                    sorted_a.sort_by(|x, y| x.0.cmp(y.0));
                    sorted_b.sort_by(|x, y| x.0.cmp(y.0));
                    return sorted_a.len() == sorted_b.len()
                        && sorted_a
                            .iter()
                            .zip(sorted_b.iter())
                            .all(|((ka, va), (kb, vb))| ka == kb && va.structurally_eq(vb));
                }
                for entry in b {
                    match map_a.get(entry.key.as_str()) {
                        Some(va) if va.structurally_eq(&entry.value) => {}
                        _ => return false,
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Converts this OpenStep value into a `plist::Value` for interop with Apple XML/binary plists.
    pub fn to_plist_value(&self) -> plist::Value {
        match self {
            PbxValue::String(s) => plist::Value::String(s.clone()),
            PbxValue::Data(d) => plist::Value::Data(d.clone()),
            PbxValue::Array(items) => {
                plist::Value::Array(items.iter().map(|i| i.value.to_plist_value()).collect())
            }
            PbxValue::Dict(entries) => {
                let mut dict = plist::Dictionary::new();
                for entry in entries {
                    dict.insert(entry.key.clone(), entry.value.to_plist_value());
                }
                plist::Value::Dictionary(dict)
            }
        }
    }

    /// Converts a `plist::Value` (for example from an XML `.pbxproj`) into a `PbxValue`.
    pub fn from_plist_value(value: &plist::Value) -> Result<Self, PbxParseError> {
        match value {
            plist::Value::String(s) => Ok(PbxValue::String(s.clone())),
            plist::Value::Boolean(b) => {
                Ok(PbxValue::String(if *b { "YES" } else { "NO" }.to_string()))
            }
            plist::Value::Integer(i) => Ok(PbxValue::String(i.to_string())),
            plist::Value::Real(r) => Ok(PbxValue::String(r.to_string())),
            plist::Value::Data(d) => Ok(PbxValue::Data(d.clone())),
            plist::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(ArrayItem::new(Self::from_plist_value(item)?, None));
                }
                Ok(PbxValue::Array(out))
            }
            plist::Value::Dictionary(dict) => {
                let mut out = Vec::with_capacity(dict.len());
                for (k, v) in dict {
                    out.push(DictEntry::new(k.clone(), Self::from_plist_value(v)?));
                }
                Ok(PbxValue::Dict(out))
            }
            plist::Value::Date(d) => Ok(PbxValue::String(d.to_xml_format())),
            plist::Value::Uid(uid) => Ok(PbxValue::String(uid.get().to_string())),
            _ => Err(PbxParseError::new(
                1,
                1,
                "unsupported plist value variant in pbxproj",
            )),
        }
    }
}

/// Parsed `.pbxproj` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxDocument {
    pub header: Option<String>,
    pub root: Vec<DictEntry>,
}

impl PbxDocument {
    pub fn new(root: Vec<DictEntry>) -> Self {
        Self {
            header: Some(DEFAULT_UTF8_HEADER.to_string()),
            root,
        }
    }

    pub fn get_entry(&self, key: &str) -> Option<&DictEntry> {
        self.root.iter().find(|e| e.key == key)
    }

    pub fn get(&self, key: &str) -> Option<&PbxValue> {
        self.get_entry(key).map(|e| &e.value)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    pub fn archive_version(&self) -> Option<&str> {
        self.get_str("archiveVersion")
    }

    pub fn object_version(&self) -> Option<&str> {
        self.get_str("objectVersion")
    }

    pub fn root_object_id(&self) -> Option<&str> {
        self.get_str("rootObject")
    }

    pub fn objects(&self) -> Option<&[DictEntry]> {
        self.get("objects")?.as_dict()
    }

    pub fn objects_mut(&mut self) -> Option<&mut Vec<DictEntry>> {
        self.root
            .iter_mut()
            .find(|e| e.key == "objects")
            .and_then(|e| e.value.as_dict_mut())
    }

    pub fn object(&self, id: &str) -> Option<&[DictEntry]> {
        self.objects()?
            .iter()
            .find(|e| e.key == id)
            .and_then(|e| e.value.as_dict())
    }

    pub fn object_value(&self, id: &str) -> Option<&PbxValue> {
        self.objects()?
            .iter()
            .find(|e| e.key == id)
            .map(|e| &e.value)
    }

    pub fn object_isa(&self, id: &str) -> Option<&str> {
        self.object_value(id)?.get_str("isa")
    }

    pub fn structurally_eq(&self, other: &Self) -> bool {
        PbxValue::Dict(self.root.clone()).structurally_eq(&PbxValue::Dict(other.root.clone()))
    }

    pub fn to_plist_value(&self) -> plist::Value {
        PbxValue::Dict(self.root.clone()).to_plist_value()
    }

    /// Serializes this document into deterministic, Xcode-compatible OpenStep `.pbxproj` text.
    pub fn to_pbxproj_string(&self) -> String {
        serialize_pbxproj(self)
    }

    /// Builds a typed graph view over all known Xcode object classes in `objects`.
    pub fn build_graph(&self) -> Result<PbxGraph, PbxParseError> {
        PbxGraph::from_document(self)
    }
}

// ---------------------------------------------------------------------------
// OpenStep Lexer & Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    LBrace,
    RBrace,
    LParen,
    RParen,
    Equals,
    Semicolon,
    Comma,
    String(String),
    Data(Vec<u8>),
    Comment(String),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
    col: usize,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    header: Option<String>,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        let src = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
            header: None,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn lex_all(mut self) -> Result<(Option<String>, Vec<Token>), PbxParseError> {
        let mut tokens = Vec::new();
        let mut seen_code = false;

        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() || b == 0x0B {
                self.bump_byte();
                continue;
            }

            let line = self.line;
            let col = self.col;

            // Line comment `// ...`
            if b == b'/' && self.peek_at(1) == Some(b'/') {
                let start = self.pos;
                while let Some(cur) = self.peek() {
                    if cur == b'\n' || cur == b'\r' {
                        break;
                    }
                    self.bump_byte();
                }
                let text = &self.src[start..self.pos];
                if !seen_code && self.header.is_none() {
                    self.header = Some(text.trim_end().to_string());
                }
                continue;
            }

            // Block comment `/* ... */`
            if b == b'/' && self.peek_at(1) == Some(b'*') {
                self.bump_byte();
                self.bump_byte();
                let start = self.pos;
                let mut closed = false;
                while self.pos < self.bytes.len() {
                    if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') {
                        let content = self.src[start..self.pos].trim().to_string();
                        self.bump_byte();
                        self.bump_byte();
                        tokens.push(Token {
                            kind: TokenKind::Comment(content),
                            line,
                            col,
                        });
                        closed = true;
                        break;
                    }
                    self.bump_char();
                }
                if !closed {
                    return Err(PbxParseError::new(
                        line,
                        col,
                        "unterminated block comment `/*`",
                    ));
                }
                continue;
            }

            seen_code = true;

            match b {
                b'{' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::LBrace,
                        line,
                        col,
                    });
                }
                b'}' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::RBrace,
                        line,
                        col,
                    });
                }
                b'(' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::LParen,
                        line,
                        col,
                    });
                }
                b')' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::RParen,
                        line,
                        col,
                    });
                }
                b'=' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::Equals,
                        line,
                        col,
                    });
                }
                b';' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::Semicolon,
                        line,
                        col,
                    });
                }
                b',' => {
                    self.bump_byte();
                    tokens.push(Token {
                        kind: TokenKind::Comma,
                        line,
                        col,
                    });
                }
                b'"' | b'\'' => {
                    let s = self.lex_quoted_string(b, line, col)?;
                    tokens.push(Token {
                        kind: TokenKind::String(s),
                        line,
                        col,
                    });
                }
                b'<' => {
                    let data = self.lex_data_literal(line, col)?;
                    tokens.push(Token {
                        kind: TokenKind::Data(data),
                        line,
                        col,
                    });
                }
                _ if is_unquoted_string_byte(b) => {
                    let s = self.lex_unquoted_string();
                    tokens.push(Token {
                        kind: TokenKind::String(s),
                        line,
                        col,
                    });
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().unwrap_or('?');
                    return Err(PbxParseError::new(
                        line,
                        col,
                        format!("unexpected character `{ch}`"),
                    ));
                }
            }
        }

        Ok((self.header, tokens))
    }

    fn lex_quoted_string(
        &mut self,
        quote: u8,
        start_line: usize,
        start_col: usize,
    ) -> Result<String, PbxParseError> {
        self.bump_byte(); // opening quote
        let mut out = String::new();
        let mut pending_high_surrogate: Option<u16> = None;

        while let Some(ch) = self.bump_char() {
            if ch as u32 == quote as u32 {
                if let Some(hi) = pending_high_surrogate.take() {
                    return Err(PbxParseError::new(
                        self.line,
                        self.col,
                        format!("unpaired UTF-16 high surrogate \\U{hi:04X}"),
                    ));
                }
                return Ok(out);
            }

            if ch != '\\' {
                if let Some(hi) = pending_high_surrogate.take() {
                    return Err(PbxParseError::new(
                        self.line,
                        self.col,
                        format!("unpaired UTF-16 high surrogate \\U{hi:04X}"),
                    ));
                }
                out.push(ch);
                continue;
            }

            let esc_line = self.line;
            let esc_col = self.col;
            let Some(esc) = self.bump_char() else {
                return Err(PbxParseError::new(
                    start_line,
                    start_col,
                    "unterminated escape sequence in quoted string",
                ));
            };

            if esc == 'U' {
                let code_unit = self.read_hex_u16();
                if let Some(hi) = pending_high_surrogate.take() {
                    if (0xDC00..=0xDFFF).contains(&code_unit) {
                        let combined =
                            0x10000 + (((hi as u32 - 0xD800) << 10) | (code_unit as u32 - 0xDC00));
                        let scalar = char::from_u32(combined).ok_or_else(|| {
                            PbxParseError::new(esc_line, esc_col, "invalid surrogate pair")
                        })?;
                        out.push(scalar);
                        continue;
                    } else {
                        return Err(PbxParseError::new(
                            esc_line,
                            esc_col,
                            format!("expected low surrogate after \\U{hi:04X}"),
                        ));
                    }
                }
                if (0xD800..=0xDBFF).contains(&code_unit) {
                    pending_high_surrogate = Some(code_unit);
                    continue;
                }
                if (0xDC00..=0xDFFF).contains(&code_unit) {
                    return Err(PbxParseError::new(
                        esc_line,
                        esc_col,
                        format!("unexpected UTF-16 low surrogate \\U{code_unit:04X}"),
                    ));
                }
                let scalar = char::from_u32(code_unit as u32).ok_or_else(|| {
                    PbxParseError::new(esc_line, esc_col, "invalid Unicode scalar in \\U escape")
                })?;
                out.push(scalar);
                continue;
            }

            if let Some(hi) = pending_high_surrogate.take() {
                return Err(PbxParseError::new(
                    esc_line,
                    esc_col,
                    format!("unpaired UTF-16 high surrogate \\U{hi:04X}"),
                ));
            }

            match esc {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'a' => out.push('\x07'),
                'b' => out.push('\x08'),
                'f' => out.push('\x0C'),
                'v' => out.push('\x0B'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '0'..='7' => {
                    let mut val: u32 = (esc as u32) - ('0' as u32);
                    for _ in 0..2 {
                        if let Some(next_b) = self.peek() {
                            if (b'0'..=b'7').contains(&next_b) {
                                self.bump_byte();
                                val = (val << 3) | ((next_b - b'0') as u32);
                            } else {
                                break;
                            }
                        }
                    }
                    out.push(decode_openstep_octal(val));
                }
                other => out.push(other),
            }
        }

        Err(PbxParseError::new(
            start_line,
            start_col,
            "unterminated quoted string",
        ))
    }

    fn read_hex_u16(&mut self) -> u16 {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let Some(b) = self.peek() else {
                break;
            };
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => break,
            };
            self.bump_byte();
            val = (val << 4) | digit;
        }
        val
    }

    fn lex_unquoted_string(&mut self) -> String {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_unquoted_string_byte(b) {
                self.bump_byte();
            } else {
                break;
            }
        }
        self.src[start..self.pos].to_string()
    }

    fn lex_data_literal(
        &mut self,
        start_line: usize,
        start_col: usize,
    ) -> Result<Vec<u8>, PbxParseError> {
        self.bump_byte(); // '<'
        let mut out = Vec::new();
        let mut hi_nibble: Option<u8> = None;
        while let Some(b) = self.bump_byte() {
            match b {
                b'>' => {
                    if hi_nibble.is_some() {
                        return Err(PbxParseError::new(
                            start_line,
                            start_col,
                            "odd number of hex digits in OpenStep data literal",
                        ));
                    }
                    return Ok(out);
                }
                b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C => {
                    if hi_nibble.is_some() {
                        return Err(PbxParseError::new(
                            self.line,
                            self.col,
                            "whitespace inside hex byte pair in OpenStep data literal",
                        ));
                    }
                }
                b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                    let nibble = match b {
                        b'0'..=b'9' => b - b'0',
                        b'a'..=b'f' => b - b'a' + 10,
                        _ => b - b'A' + 10,
                    };
                    if let Some(hi) = hi_nibble.take() {
                        out.push((hi << 4) | nibble);
                    } else {
                        hi_nibble = Some(nibble);
                    }
                }
                _ => {
                    return Err(PbxParseError::new(
                        self.line,
                        self.col,
                        format!("invalid byte `{}` in OpenStep data literal", b as char),
                    ));
                }
            }
        }
        Err(PbxParseError::new(
            start_line,
            start_col,
            "unterminated OpenStep data literal `<...>`",
        ))
    }
}

fn is_unquoted_string_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'/' | b':' | b'.' | b'-')
}

/// Apple CoreFoundation OpenStep plist octal escape map for bytes `0x80..=0xFF`
/// (NeXTSTEP character encoding, matching `/usr/bin/plutil`).
const NEXTSTEP_HIGH_OCTAL_MAP: [u16; 128] = [
    0x00A0, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB,
    0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D9,
    0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00B5, 0x00D7, 0x00F7, 0x00A9, 0x00A1, 0x00A2, 0x00A3,
    0x2044, 0x00A5, 0x0192, 0x00A7, 0x00A4, 0x2019, 0x201C, 0x00AB, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x00AE, 0x2013, 0x2020, 0x2021, 0x00B7, 0x00A6, 0x00B6, 0x2022, 0x201A, 0x201E, 0x201D, 0x00BB,
    0x2026, 0x2030, 0x00AC, 0x00BF, 0x00B9, 0x02CB, 0x00B4, 0x02C6, 0x02DC, 0x00AF, 0x02D8, 0x02D9,
    0x00A8, 0x00B2, 0x02DA, 0x00B8, 0x00B3, 0x02DD, 0x02DB, 0x02C7, 0x2014, 0x00B1, 0x00BC, 0x00BD,
    0x00BE, 0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00C6, 0x00ED, 0x00AA, 0x00EE, 0x00EF, 0x00F0, 0x00F1, 0x0141, 0x00D8, 0x0152, 0x00BA,
    0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00E6, 0x00F9, 0x00FA, 0x00FB, 0x0131, 0x00FC, 0x00FD,
    0x0142, 0x00F8, 0x0153, 0x00DF, 0x00FE, 0x00FF, 0x0000, 0x0000,
];

fn decode_openstep_octal(val: u32) -> char {
    let byte = (val & 0xFF) as u8;
    if byte < 0x80 {
        byte as char
    } else {
        let cp = NEXTSTEP_HIGH_OCTAL_MAP[(byte - 0x80) as usize] as u32;
        char::from_u32(cp).unwrap_or('\0')
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn skip_comments(&mut self) {
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comment(_))) {
            self.pos += 1;
        }
    }

    fn take_trailing_comment(&mut self) -> Option<String> {
        let mut last = None;
        while let Some(Token {
            kind: TokenKind::Comment(text),
            ..
        }) = self.peek()
        {
            if !is_section_banner(text) {
                last = Some(text.clone());
            }
            self.pos += 1;
        }
        last
    }

    fn expect_kind(&mut self, expected: &TokenKind, label: &str) -> Result<(), PbxParseError> {
        self.skip_comments();
        match self.bump() {
            Some(tok) if &tok.kind == expected => Ok(()),
            Some(tok) => Err(PbxParseError::new(
                tok.line,
                tok.col,
                format!("expected {label}, found {:?}", tok.kind),
            )),
            None => Err(PbxParseError::new(
                1,
                1,
                format!("unexpected EOF; expected {label}"),
            )),
        }
    }

    fn parse_document(&mut self, header: Option<String>) -> Result<PbxDocument, PbxParseError> {
        self.skip_comments();
        let root = self.parse_dict()?;
        self.skip_comments();
        if let Some(tok) = self.peek() {
            return Err(PbxParseError::new(
                tok.line,
                tok.col,
                format!("unexpected trailing token {:?}", tok.kind),
            ));
        }
        Ok(PbxDocument { header, root })
    }

    fn parse_value(&mut self) -> Result<PbxValue, PbxParseError> {
        self.skip_comments();
        let tok = self.peek().ok_or_else(|| {
            PbxParseError::new(1, 1, "unexpected EOF while parsing OpenStep value")
        })?;
        match &tok.kind {
            TokenKind::LBrace => Ok(PbxValue::Dict(self.parse_dict()?)),
            TokenKind::LParen => Ok(PbxValue::Array(self.parse_array()?)),
            TokenKind::String(s) => {
                let s = s.clone();
                self.pos += 1;
                Ok(PbxValue::String(s))
            }
            TokenKind::Data(d) => {
                let d = d.clone();
                self.pos += 1;
                Ok(PbxValue::Data(d))
            }
            other => Err(PbxParseError::new(
                tok.line,
                tok.col,
                format!("expected value, found {other:?}"),
            )),
        }
    }

    fn parse_dict(&mut self) -> Result<Vec<DictEntry>, PbxParseError> {
        self.expect_kind(&TokenKind::LBrace, "`{`")?;
        let mut entries = Vec::new();
        loop {
            self.skip_comments();
            match self.peek() {
                Some(Token {
                    kind: TokenKind::RBrace,
                    ..
                }) => {
                    self.pos += 1;
                    break;
                }
                Some(Token {
                    kind: TokenKind::String(k),
                    ..
                }) => {
                    let key = k.clone();
                    self.pos += 1;
                    let key_comment = self.take_trailing_comment();
                    self.expect_kind(&TokenKind::Equals, "`=`")?;
                    let value = self.parse_value()?;
                    let value_comment = self.take_trailing_comment();
                    self.expect_kind(&TokenKind::Semicolon, "`;`")?;
                    entries.push(DictEntry {
                        key,
                        key_comment,
                        value,
                        value_comment,
                    });
                }
                Some(tok) => {
                    return Err(PbxParseError::new(
                        tok.line,
                        tok.col,
                        format!("expected dictionary key or `}}`, found {:?}", tok.kind),
                    ));
                }
                None => {
                    return Err(PbxParseError::new(
                        1,
                        1,
                        "unexpected EOF inside dictionary `{ ... }`",
                    ));
                }
            }
        }
        Ok(entries)
    }

    fn parse_array(&mut self) -> Result<Vec<ArrayItem>, PbxParseError> {
        self.expect_kind(&TokenKind::LParen, "`(`")?;
        let mut items = Vec::new();
        loop {
            self.skip_comments();
            match self.peek() {
                Some(Token {
                    kind: TokenKind::RParen,
                    ..
                }) => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {
                    let value = self.parse_value()?;
                    let comment = self.take_trailing_comment();
                    items.push(ArrayItem { value, comment });
                    self.skip_comments();
                    match self.peek() {
                        Some(Token {
                            kind: TokenKind::Comma,
                            ..
                        }) => {
                            self.pos += 1;
                        }
                        Some(Token {
                            kind: TokenKind::RParen,
                            ..
                        }) => {
                            self.pos += 1;
                            break;
                        }
                        Some(tok) => {
                            return Err(PbxParseError::new(
                                tok.line,
                                tok.col,
                                format!("expected `,` or `)` in array, found {:?}", tok.kind),
                            ));
                        }
                        None => {
                            return Err(PbxParseError::new(
                                1,
                                1,
                                "unexpected EOF inside array `( ... )`",
                            ));
                        }
                    }
                }
                None => {
                    return Err(PbxParseError::new(
                        1,
                        1,
                        "unexpected EOF inside array `( ... )`",
                    ));
                }
            }
        }
        Ok(items)
    }
}

fn is_section_banner(comment: &str) -> bool {
    let trimmed = comment.trim();
    (trimmed.starts_with("Begin ") || trimmed.starts_with("End ")) && trimmed.ends_with(" section")
}

/// Parses an OpenStep (or XML plist) `.pbxproj` document into a lossless `PbxDocument`.
pub fn parse_pbxproj(input: &str) -> Result<PbxDocument, PbxParseError> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input).trim_start();
    if trimmed.starts_with("<?xml") {
        let value = plist::Value::from_reader_xml(trimmed.as_bytes())
            .map_err(|err| PbxParseError::new(1, 1, format!("XML pbxproj parse error: {err}")))?;
        let pbx = PbxValue::from_plist_value(&value)?;
        let PbxValue::Dict(root) = pbx else {
            return Err(PbxParseError::new(
                1,
                1,
                "XML pbxproj root must be a dictionary",
            ));
        };
        return Ok(PbxDocument::new(root));
    }

    let lexer = Lexer::new(input);
    let (header, tokens) = lexer.lex_all()?;
    let mut parser = Parser::new(tokens);
    parser.parse_document(header)
}

// ---------------------------------------------------------------------------
// Deterministic Xcode-Compatible Serializer
// ---------------------------------------------------------------------------

/// Determines whether a string is safe to emit unquoted in OpenStep `.pbxproj` syntax.
pub fn can_emit_unquoted(s: &str) -> bool {
    if s.is_empty() || s.contains("//") || s.starts_with('.') {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/'))
}

/// Formats a string token as either an OpenStep unquoted identifier or an escaped double-quoted string.
pub fn format_pbx_string(s: &str) -> String {
    if can_emit_unquoted(s) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                use fmt::Write as _;
                let _ = write!(out, "\\U{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_inline_comment(comment: &str) -> String {
    let sanitized = comment.replace("/*", "/ *").replace("*/", "* /");
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        format!(" /* {trimmed} */")
    }
}

fn write_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push('\t');
    }
}

fn format_data_literal(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2 + 2);
    out.push('<');
    for (i, b) in data.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        use fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out.push('>');
    out
}

fn is_single_line_object_isa(isa: &str) -> bool {
    matches!(isa, "PBXBuildFile" | "PBXFileReference")
}

fn sorted_dict_entries(entries: &[DictEntry], isa_first: bool) -> Vec<&DictEntry> {
    let mut refs: Vec<&DictEntry> = entries.iter().collect();
    refs.sort_by(|a, b| {
        if isa_first {
            match (a.key == "isa", b.key == "isa") {
                (true, false) => return std::cmp::Ordering::Less,
                (false, true) => return std::cmp::Ordering::Greater,
                _ => {}
            }
        }
        a.key.cmp(&b.key)
    });
    refs
}

fn write_value_inline(out: &mut String, val: &PbxValue) {
    match val {
        PbxValue::String(s) => out.push_str(&format_pbx_string(s)),
        PbxValue::Data(d) => out.push_str(&format_data_literal(d)),
        PbxValue::Array(items) => {
            out.push('(');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(' ');
                }
                write_value_inline(out, &item.value);
                if let Some(c) = &item.comment {
                    out.push_str(&format_inline_comment(c));
                }
                out.push(',');
            }
            out.push(')');
        }
        PbxValue::Dict(entries) => {
            out.push('{');
            for entry in sorted_dict_entries(entries, true) {
                out.push_str(&format_pbx_string(&entry.key));
                if let Some(c) = &entry.key_comment {
                    out.push_str(&format_inline_comment(c));
                }
                out.push_str(" = ");
                write_value_inline(out, &entry.value);
                if let Some(c) = &entry.value_comment {
                    out.push_str(&format_inline_comment(c));
                }
                out.push_str("; ");
            }
            out.push('}');
        }
    }
}

fn write_value_multiline(out: &mut String, val: &PbxValue, depth: usize, isa_first: bool) {
    match val {
        PbxValue::String(s) => out.push_str(&format_pbx_string(s)),
        PbxValue::Data(d) => out.push_str(&format_data_literal(d)),
        PbxValue::Array(items) => {
            out.push_str("(\n");
            for item in items {
                write_indent(out, depth + 1);
                write_value_multiline(out, &item.value, depth + 1, false);
                if let Some(c) = &item.comment {
                    out.push_str(&format_inline_comment(c));
                }
                out.push_str(",\n");
            }
            write_indent(out, depth);
            out.push(')');
        }
        PbxValue::Dict(entries) => {
            if entries.is_empty() {
                out.push_str("{\n");
                write_indent(out, depth);
                out.push('}');
                return;
            }
            out.push_str("{\n");
            for entry in sorted_dict_entries(entries, isa_first) {
                write_indent(out, depth + 1);
                out.push_str(&format_pbx_string(&entry.key));
                if let Some(c) = &entry.key_comment {
                    out.push_str(&format_inline_comment(c));
                }
                out.push_str(" = ");
                write_value_multiline(out, &entry.value, depth + 1, false);
                if let Some(c) = &entry.value_comment {
                    out.push_str(&format_inline_comment(c));
                }
                out.push_str(";\n");
            }
            write_indent(out, depth);
            out.push('}');
        }
    }
}

/// Serializes a `PbxDocument` into deterministic Xcode-compatible OpenStep `.pbxproj` text,
/// grouping `objects` by `isa` section and sorting object IDs and dictionary keys canonically.
pub fn serialize_pbxproj(doc: &PbxDocument) -> String {
    let mut out = String::new();
    let header = doc
        .header
        .as_deref()
        .unwrap_or(DEFAULT_UTF8_HEADER)
        .trim_end();
    out.push_str(header);
    out.push_str("\n{\n");

    let canonical_top_order = [
        "archiveVersion",
        "classes",
        "objectVersion",
        "objects",
        "rootObject",
    ];
    let mut top_entries: Vec<&DictEntry> = doc.root.iter().collect();
    top_entries.sort_by(|a, b| {
        let pos_a = canonical_top_order
            .iter()
            .position(|&k| k == a.key.as_str())
            .unwrap_or(usize::MAX);
        let pos_b = canonical_top_order
            .iter()
            .position(|&k| k == b.key.as_str())
            .unwrap_or(usize::MAX);
        pos_a.cmp(&pos_b).then_with(|| a.key.cmp(&b.key))
    });

    for entry in top_entries {
        write_indent(&mut out, 1);
        out.push_str(&format_pbx_string(&entry.key));
        if let Some(c) = &entry.key_comment {
            out.push_str(&format_inline_comment(c));
        }
        out.push_str(" = ");
        if entry.key == "objects" {
            if let PbxValue::Dict(objects) = &entry.value {
                write_objects_section(&mut out, objects);
            } else {
                write_value_multiline(&mut out, &entry.value, 1, false);
            }
        } else {
            write_value_multiline(&mut out, &entry.value, 1, false);
        }
        if let Some(c) = &entry.value_comment {
            out.push_str(&format_inline_comment(c));
        }
        out.push_str(";\n");
    }

    out.push_str("}\n");
    out
}

fn write_objects_section(out: &mut String, objects: &[DictEntry]) {
    out.push_str("{\n");
    let mut by_isa: BTreeMap<&str, Vec<&DictEntry>> = BTreeMap::new();
    for obj in objects {
        let isa = obj.value.get_str("isa").unwrap_or("ZZUnknownObject");
        by_isa.entry(isa).or_default().push(obj);
    }

    for (isa, mut entries) in by_isa {
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        out.push('\n');
        out.push_str(&format!("/* Begin {isa} section */\n"));
        for obj in entries {
            write_indent(out, 2);
            out.push_str(&format_pbx_string(&obj.key));
            if let Some(c) = &obj.key_comment {
                out.push_str(&format_inline_comment(c));
            }
            out.push_str(" = ");
            if is_single_line_object_isa(isa) {
                write_value_inline(out, &obj.value);
            } else {
                write_value_multiline(out, &obj.value, 2, true);
            }
            if let Some(c) = &obj.value_comment {
                out.push_str(&format_inline_comment(c));
            }
            out.push_str(";\n");
        }
        out.push_str(&format!("/* End {isa} section */\n"));
    }

    write_indent(out, 1);
    out.push('}');
}

// ---------------------------------------------------------------------------
// Typed Graph Helper Layer (14 core Xcode object types + unknown preservation)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxProject {
    pub id: String,
    pub main_group: Option<String>,
    pub product_ref_group: Option<String>,
    pub build_configuration_list: Option<String>,
    pub targets: Vec<String>,
    pub package_references: Vec<String>,
    pub compatibility_version: Option<String>,
    pub development_region: Option<String>,
    pub known_regions: Vec<String>,
    pub attributes: Option<PbxValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxNativeTarget {
    pub id: String,
    pub name: Option<String>,
    pub product_name: Option<String>,
    pub product_type: Option<String>,
    pub product_reference: Option<String>,
    pub build_configuration_list: Option<String>,
    pub build_phases: Vec<String>,
    pub build_rules: Vec<String>,
    pub dependencies: Vec<String>,
    pub package_product_dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxAggregateTarget {
    pub id: String,
    pub name: Option<String>,
    pub product_name: Option<String>,
    pub build_configuration_list: Option<String>,
    pub build_phases: Vec<String>,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxGroup {
    pub id: String,
    pub name: Option<String>,
    pub path: Option<String>,
    pub source_tree: Option<String>,
    pub children: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxVariantGroup {
    pub id: String,
    pub name: Option<String>,
    pub path: Option<String>,
    pub source_tree: Option<String>,
    pub children: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxFileReference {
    pub id: String,
    pub name: Option<String>,
    pub path: Option<String>,
    pub source_tree: Option<String>,
    pub last_known_file_type: Option<String>,
    pub explicit_file_type: Option<String>,
    pub file_encoding: Option<String>,
    pub include_in_index: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxBuildFile {
    pub id: String,
    pub file_ref: Option<String>,
    pub product_ref: Option<String>,
    pub settings: Option<PbxValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxSourcesBuildPhase {
    pub id: String,
    pub build_action_mask: Option<String>,
    pub files: Vec<String>,
    pub run_only_for_deployment_postprocessing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxResourcesBuildPhase {
    pub id: String,
    pub build_action_mask: Option<String>,
    pub files: Vec<String>,
    pub run_only_for_deployment_postprocessing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxFrameworksBuildPhase {
    pub id: String,
    pub build_action_mask: Option<String>,
    pub files: Vec<String>,
    pub run_only_for_deployment_postprocessing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcConfigurationList {
    pub id: String,
    pub build_configurations: Vec<String>,
    pub default_configuration_is_visible: Option<String>,
    pub default_configuration_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcBuildConfiguration {
    pub id: String,
    pub name: Option<String>,
    pub base_configuration_reference: Option<String>,
    pub build_settings: BTreeMap<String, PbxValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcRemoteSwiftPackageReference {
    pub id: String,
    pub repository_url: Option<String>,
    pub requirement: Option<PbxValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcSwiftPackageProductDependency {
    pub id: String,
    pub package: Option<String>,
    pub product_name: Option<String>,
}

/// Typed representation of every object inside `objects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PbxObject {
    Project(PbxProject),
    NativeTarget(PbxNativeTarget),
    AggregateTarget(PbxAggregateTarget),
    Group(PbxGroup),
    VariantGroup(PbxVariantGroup),
    FileReference(PbxFileReference),
    BuildFile(PbxBuildFile),
    SourcesBuildPhase(PbxSourcesBuildPhase),
    ResourcesBuildPhase(PbxResourcesBuildPhase),
    FrameworksBuildPhase(PbxFrameworksBuildPhase),
    ConfigurationList(XcConfigurationList),
    BuildConfiguration(XcBuildConfiguration),
    RemoteSwiftPackageReference(XcRemoteSwiftPackageReference),
    SwiftPackageProductDependency(XcSwiftPackageProductDependency),
    Other {
        id: String,
        isa: String,
        fields: Vec<DictEntry>,
    },
}

impl PbxObject {
    pub fn id(&self) -> &str {
        match self {
            Self::Project(o) => &o.id,
            Self::NativeTarget(o) => &o.id,
            Self::AggregateTarget(o) => &o.id,
            Self::Group(o) => &o.id,
            Self::VariantGroup(o) => &o.id,
            Self::FileReference(o) => &o.id,
            Self::BuildFile(o) => &o.id,
            Self::SourcesBuildPhase(o) => &o.id,
            Self::ResourcesBuildPhase(o) => &o.id,
            Self::FrameworksBuildPhase(o) => &o.id,
            Self::ConfigurationList(o) => &o.id,
            Self::BuildConfiguration(o) => &o.id,
            Self::RemoteSwiftPackageReference(o) => &o.id,
            Self::SwiftPackageProductDependency(o) => &o.id,
            Self::Other { id, .. } => id,
        }
    }

    pub fn isa(&self) -> &str {
        match self {
            Self::Project(_) => "PBXProject",
            Self::NativeTarget(_) => "PBXNativeTarget",
            Self::AggregateTarget(_) => "PBXAggregateTarget",
            Self::Group(_) => "PBXGroup",
            Self::VariantGroup(_) => "PBXVariantGroup",
            Self::FileReference(_) => "PBXFileReference",
            Self::BuildFile(_) => "PBXBuildFile",
            Self::SourcesBuildPhase(_) => "PBXSourcesBuildPhase",
            Self::ResourcesBuildPhase(_) => "PBXResourcesBuildPhase",
            Self::FrameworksBuildPhase(_) => "PBXFrameworksBuildPhase",
            Self::ConfigurationList(_) => "XCConfigurationList",
            Self::BuildConfiguration(_) => "XCBuildConfiguration",
            Self::RemoteSwiftPackageReference(_) => "XCRemoteSwiftPackageReference",
            Self::SwiftPackageProductDependency(_) => "XCSwiftPackageProductDependency",
            Self::Other { isa, .. } => isa,
        }
    }

    pub fn from_entry(id: &str, value: &PbxValue) -> Result<Self, PbxParseError> {
        let Some(entries) = value.as_dict() else {
            return Err(PbxParseError::new(
                1,
                1,
                format!("object `{id}` must be a dictionary"),
            ));
        };
        let isa = value.get_str("isa").unwrap_or("");
        let opt_str = |k: &str| value.get_str(k).map(ToOwned::to_owned);
        let obj = match isa {
            "PBXProject" => Self::Project(PbxProject {
                id: id.to_string(),
                main_group: opt_str("mainGroup"),
                product_ref_group: opt_str("productRefGroup"),
                build_configuration_list: opt_str("buildConfigurationList"),
                targets: value.get_string_list("targets"),
                package_references: value.get_string_list("packageReferences"),
                compatibility_version: opt_str("compatibilityVersion"),
                development_region: opt_str("developmentRegion"),
                known_regions: value.get_string_list("knownRegions"),
                attributes: value.get("attributes").cloned(),
            }),
            "PBXNativeTarget" => Self::NativeTarget(PbxNativeTarget {
                id: id.to_string(),
                name: opt_str("name"),
                product_name: opt_str("productName"),
                product_type: opt_str("productType"),
                product_reference: opt_str("productReference"),
                build_configuration_list: opt_str("buildConfigurationList"),
                build_phases: value.get_string_list("buildPhases"),
                build_rules: value.get_string_list("buildRules"),
                dependencies: value.get_string_list("dependencies"),
                package_product_dependencies: value.get_string_list("packageProductDependencies"),
            }),
            "PBXAggregateTarget" => Self::AggregateTarget(PbxAggregateTarget {
                id: id.to_string(),
                name: opt_str("name"),
                product_name: opt_str("productName"),
                build_configuration_list: opt_str("buildConfigurationList"),
                build_phases: value.get_string_list("buildPhases"),
                dependencies: value.get_string_list("dependencies"),
            }),
            "PBXGroup" => Self::Group(PbxGroup {
                id: id.to_string(),
                name: opt_str("name"),
                path: opt_str("path"),
                source_tree: opt_str("sourceTree"),
                children: value.get_string_list("children"),
            }),
            "PBXVariantGroup" => Self::VariantGroup(PbxVariantGroup {
                id: id.to_string(),
                name: opt_str("name"),
                path: opt_str("path"),
                source_tree: opt_str("sourceTree"),
                children: value.get_string_list("children"),
            }),
            "PBXFileReference" => Self::FileReference(PbxFileReference {
                id: id.to_string(),
                name: opt_str("name"),
                path: opt_str("path"),
                source_tree: opt_str("sourceTree"),
                last_known_file_type: opt_str("lastKnownFileType"),
                explicit_file_type: opt_str("explicitFileType"),
                file_encoding: opt_str("fileEncoding"),
                include_in_index: opt_str("includeInIndex"),
            }),
            "PBXBuildFile" => Self::BuildFile(PbxBuildFile {
                id: id.to_string(),
                file_ref: opt_str("fileRef"),
                product_ref: opt_str("productRef"),
                settings: value.get("settings").cloned(),
            }),
            "PBXSourcesBuildPhase" => Self::SourcesBuildPhase(PbxSourcesBuildPhase {
                id: id.to_string(),
                build_action_mask: opt_str("buildActionMask"),
                files: value.get_string_list("files"),
                run_only_for_deployment_postprocessing: opt_str(
                    "runOnlyForDeploymentPostprocessing",
                ),
            }),
            "PBXResourcesBuildPhase" => Self::ResourcesBuildPhase(PbxResourcesBuildPhase {
                id: id.to_string(),
                build_action_mask: opt_str("buildActionMask"),
                files: value.get_string_list("files"),
                run_only_for_deployment_postprocessing: opt_str(
                    "runOnlyForDeploymentPostprocessing",
                ),
            }),
            "PBXFrameworksBuildPhase" => Self::FrameworksBuildPhase(PbxFrameworksBuildPhase {
                id: id.to_string(),
                build_action_mask: opt_str("buildActionMask"),
                files: value.get_string_list("files"),
                run_only_for_deployment_postprocessing: opt_str(
                    "runOnlyForDeploymentPostprocessing",
                ),
            }),
            "XCConfigurationList" => Self::ConfigurationList(XcConfigurationList {
                id: id.to_string(),
                build_configurations: value.get_string_list("buildConfigurations"),
                default_configuration_is_visible: opt_str("defaultConfigurationIsVisible"),
                default_configuration_name: opt_str("defaultConfigurationName"),
            }),
            "XCBuildConfiguration" => {
                let mut build_settings = BTreeMap::new();
                if let Some(settings) = value.get("buildSettings").and_then(PbxValue::as_dict) {
                    for s in settings {
                        build_settings.insert(s.key.clone(), s.value.clone());
                    }
                }
                Self::BuildConfiguration(XcBuildConfiguration {
                    id: id.to_string(),
                    name: opt_str("name"),
                    base_configuration_reference: opt_str("baseConfigurationReference"),
                    build_settings,
                })
            }
            "XCRemoteSwiftPackageReference" => {
                Self::RemoteSwiftPackageReference(XcRemoteSwiftPackageReference {
                    id: id.to_string(),
                    repository_url: opt_str("repositoryURL"),
                    requirement: value.get("requirement").cloned(),
                })
            }
            "XCSwiftPackageProductDependency" => {
                Self::SwiftPackageProductDependency(XcSwiftPackageProductDependency {
                    id: id.to_string(),
                    package: opt_str("package"),
                    product_name: opt_str("productName"),
                })
            }
            other => Self::Other {
                id: id.to_string(),
                isa: other.to_string(),
                fields: entries.to_vec(),
            },
        };
        Ok(obj)
    }
}

/// Typed indexed graph over a parsed `PbxDocument`.
#[derive(Debug, Clone)]
pub struct PbxGraph {
    pub root_object_id: String,
    pub objects: BTreeMap<String, PbxObject>,
}

impl PbxGraph {
    pub fn from_document(doc: &PbxDocument) -> Result<Self, PbxParseError> {
        let root_object_id = doc
            .root_object_id()
            .ok_or_else(|| PbxParseError::new(1, 1, "missing top-level `rootObject`"))?
            .to_string();
        let raw_objects = doc
            .objects()
            .ok_or_else(|| PbxParseError::new(1, 1, "missing top-level `objects` dictionary"))?;

        let mut objects = BTreeMap::new();
        for entry in raw_objects {
            let typed = PbxObject::from_entry(&entry.key, &entry.value)?;
            objects.insert(entry.key.clone(), typed);
        }

        Ok(Self {
            root_object_id,
            objects,
        })
    }

    pub fn project(&self) -> Option<&PbxProject> {
        match self.objects.get(&self.root_object_id) {
            Some(PbxObject::Project(p)) => Some(p),
            _ => None,
        }
    }

    pub fn native_targets(&self) -> Vec<&PbxNativeTarget> {
        self.objects
            .values()
            .filter_map(|o| match o {
                PbxObject::NativeTarget(t) => Some(t),
                _ => None,
            })
            .collect()
    }

    pub fn aggregate_targets(&self) -> Vec<&PbxAggregateTarget> {
        self.objects
            .values()
            .filter_map(|o| match o {
                PbxObject::AggregateTarget(t) => Some(t),
                _ => None,
            })
            .collect()
    }

    pub fn group(&self, id: &str) -> Option<&PbxGroup> {
        match self.objects.get(id) {
            Some(PbxObject::Group(g)) => Some(g),
            _ => None,
        }
    }

    pub fn variant_group(&self, id: &str) -> Option<&PbxVariantGroup> {
        match self.objects.get(id) {
            Some(PbxObject::VariantGroup(g)) => Some(g),
            _ => None,
        }
    }

    pub fn file_reference(&self, id: &str) -> Option<&PbxFileReference> {
        match self.objects.get(id) {
            Some(PbxObject::FileReference(f)) => Some(f),
            _ => None,
        }
    }

    pub fn build_file(&self, id: &str) -> Option<&PbxBuildFile> {
        match self.objects.get(id) {
            Some(PbxObject::BuildFile(b)) => Some(b),
            _ => None,
        }
    }

    pub fn configuration_list(&self, id: &str) -> Option<&XcConfigurationList> {
        match self.objects.get(id) {
            Some(PbxObject::ConfigurationList(c)) => Some(c),
            _ => None,
        }
    }

    pub fn build_configuration(&self, id: &str) -> Option<&XcBuildConfiguration> {
        match self.objects.get(id) {
            Some(PbxObject::BuildConfiguration(c)) => Some(c),
            _ => None,
        }
    }

    pub fn remote_package_reference(&self, id: &str) -> Option<&XcRemoteSwiftPackageReference> {
        match self.objects.get(id) {
            Some(PbxObject::RemoteSwiftPackageReference(p)) => Some(p),
            _ => None,
        }
    }

    pub fn package_product_dependency(&self, id: &str) -> Option<&XcSwiftPackageProductDependency> {
        match self.objects.get(id) {
            Some(PbxObject::SwiftPackageProductDependency(p)) => Some(p),
            _ => None,
        }
    }

    /// Computes an idiomatic Xcode inline comment label for any object ID in this graph.
    pub fn display_comment(&self, id: &str) -> Option<String> {
        let obj = self.objects.get(id)?;
        match obj {
            PbxObject::Project(_) => Some("Project object".to_string()),
            PbxObject::NativeTarget(t) => t.name.clone().or_else(|| t.product_name.clone()),
            PbxObject::AggregateTarget(t) => t.name.clone().or_else(|| t.product_name.clone()),
            PbxObject::Group(g) => g.name.clone().or_else(|| g.path.clone()),
            PbxObject::VariantGroup(g) => g.name.clone().or_else(|| g.path.clone()),
            PbxObject::FileReference(f) => f
                .name
                .clone()
                .or_else(|| f.path.as_deref().map(path_basename).map(ToOwned::to_owned)),
            PbxObject::BuildFile(b) => {
                let item_name = b
                    .file_ref
                    .as_deref()
                    .and_then(|fid| self.display_comment(fid))
                    .or_else(|| {
                        b.product_ref
                            .as_deref()
                            .and_then(|pid| self.display_comment(pid))
                    })?;
                let phase_label = self.find_phase_label_for_build_file(id);
                Some(match phase_label {
                    Some(phase) => format!("{item_name} in {phase}"),
                    None => item_name,
                })
            }
            PbxObject::SourcesBuildPhase(_) => Some("Sources".to_string()),
            PbxObject::ResourcesBuildPhase(_) => Some("Resources".to_string()),
            PbxObject::FrameworksBuildPhase(_) => Some("Frameworks".to_string()),
            PbxObject::ConfigurationList(_) => {
                if let Some(proj) = self.project()
                    && proj.build_configuration_list.as_deref() == Some(id)
                {
                    return Some("Build configuration list for PBXProject".to_string());
                }
                for t in self.native_targets() {
                    if t.build_configuration_list.as_deref() == Some(id) {
                        let name = t.name.as_deref().unwrap_or("Target");
                        return Some(format!(
                            "Build configuration list for PBXNativeTarget \"{name}\""
                        ));
                    }
                }
                for t in self.aggregate_targets() {
                    if t.build_configuration_list.as_deref() == Some(id) {
                        let name = t.name.as_deref().unwrap_or("Target");
                        return Some(format!(
                            "Build configuration list for PBXAggregateTarget \"{name}\""
                        ));
                    }
                }
                Some("Build configuration list".to_string())
            }
            PbxObject::BuildConfiguration(c) => c.name.clone(),
            PbxObject::RemoteSwiftPackageReference(p) => p
                .repository_url
                .as_deref()
                .map(|url| format!("XCRemoteSwiftPackageReference \"{url}\"")),
            PbxObject::SwiftPackageProductDependency(p) => p.product_name.clone(),
            PbxObject::Other { isa, fields, .. } => fields
                .iter()
                .find(|e| e.key == "name")
                .and_then(|e| e.value.as_str())
                .map(ToOwned::to_owned)
                .or_else(|| Some(isa.clone())),
        }
    }

    fn find_phase_label_for_build_file(&self, build_file_id: &str) -> Option<&'static str> {
        for obj in self.objects.values() {
            match obj {
                PbxObject::SourcesBuildPhase(p) if p.files.iter().any(|f| f == build_file_id) => {
                    return Some("Sources");
                }
                PbxObject::ResourcesBuildPhase(p) if p.files.iter().any(|f| f == build_file_id) => {
                    return Some("Resources");
                }
                PbxObject::FrameworksBuildPhase(p)
                    if p.files.iter().any(|f| f == build_file_id) =>
                {
                    return Some("Frameworks");
                }
                PbxObject::Other { isa, fields, .. } => {
                    let has_file = fields
                        .iter()
                        .find(|e| e.key == "files")
                        .and_then(|e| e.value.as_array())
                        .is_some_and(|arr| {
                            arr.iter().any(|i| i.value.as_str() == Some(build_file_id))
                        });
                    if has_file {
                        return Some(match isa.as_str() {
                            "PBXHeadersBuildPhase" => "Headers",
                            "PBXCopyFilesBuildPhase" => "CopyFiles",
                            _ => "BuildPhase",
                        });
                    }
                }
                _ => {}
            }
        }
        None
    }
}

fn path_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
