//! Semantic 3-way merge engine for Xcode 15+ `Localizable.xcstrings` String Catalogs.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;

/// Error returned when an `.xcstrings` input is not valid JSON or lacks catalog structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XcstringsError {
    Parse { side: &'static str, message: String },
    InvalidCatalog { side: &'static str, message: String },
}

impl fmt::Display for XcstringsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { side, message } => {
                write!(f, "failed to parse {side} xcstrings JSON: {message}")
            }
            Self::InvalidCatalog { side, message } => {
                write!(f, "invalid {side} xcstrings catalog: {message}")
            }
        }
    }
}

impl std::error::Error for XcstringsError {}

/// Kind of conflict detected while merging `Localizable.xcstrings`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum XcstringsConflictKind {
    TranslationDivergence,
    MetadataDivergence,
    DeleteVsModify,
    CatalogHeaderDivergence,
}

/// Structured conflict for an `.xcstrings` catalog merge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct XcstringsConflict {
    pub kind: XcstringsConflictKind,
    pub string_key: String,
    pub locale: Option<String>,
    pub field: Option<String>,
    pub base_value: Option<String>,
    pub ours_value: Option<String>,
    pub theirs_value: Option<String>,
    pub description: String,
}

impl fmt::Display for XcstringsConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.locale, &self.field) {
            (Some(loc), _) => write!(
                f,
                "{:?} on ({:?}, {:?}): {}",
                self.kind, self.string_key, loc, self.description
            ),
            (None, Some(field)) => write!(
                f,
                "{:?} on ({:?}) [{}]: {}",
                self.kind, self.string_key, field, self.description
            ),
            (None, None) => write!(
                f,
                "{:?} on ({:?}): {}",
                self.kind, self.string_key, self.description
            ),
        }
    }
}

/// Summary statistics from a clean `.xcstrings` merge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcstringsMergeStats {
    pub total_keys: usize,
    pub keys_added: usize,
    pub keys_deleted: usize,
    pub locales_merged: usize,
}

/// Result of a clean `.xcstrings` merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcstringsMergeResult {
    pub content: String,
    pub stats: XcstringsMergeStats,
}

/// Outcome of `merge_xcstrings_3way`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum XcstringsMergeOutcome {
    Clean(XcstringsMergeResult),
    Conflict(Vec<XcstringsConflict>),
}

impl XcstringsMergeOutcome {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }

    pub fn conflicts(&self) -> &[XcstringsConflict] {
        match self {
            Self::Clean(_) => &[],
            Self::Conflict(c) => c.as_slice(),
        }
    }
}

fn parse_catalog(raw: &str, side: &'static str) -> Result<Map<String, Value>, XcstringsError> {
    let parsed: Value = serde_json::from_str(raw).map_err(|e| XcstringsError::Parse {
        side,
        message: e.to_string(),
    })?;
    let Value::Object(obj) = parsed else {
        return Err(XcstringsError::InvalidCatalog {
            side,
            message: "top-level JSON value must be an object".to_string(),
        });
    };
    if let Some(strings) = obj.get("strings") {
        if !strings.is_object() {
            return Err(XcstringsError::InvalidCatalog {
                side,
                message: "`strings` field must be a JSON object".to_string(),
            });
        }
    } else {
        return Err(XcstringsError::InvalidCatalog {
            side,
            message: "missing required `strings` object".to_string(),
        });
    }
    Ok(obj)
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted_keys: Vec<&String> = map.keys().collect();
            sorted_keys.sort();
            let mut out = Map::new();
            for k in sorted_keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn json_summary(val: &Value) -> String {
    serde_json::to_string(&canonicalize_json(val)).unwrap_or_else(|_| val.to_string())
}

/// Performs a semantic 3-way merge of Xcode 15+ `Localizable.xcstrings` JSON catalogs
/// keyed by `(string_key, locale_tag)`.
///
/// Concurrent additions of different string keys or different locales for the same key merge
/// cleanly and deterministically. Divergent edits to the same `(string_key, locale_tag)` or
/// delete-vs-modify edits return `XcstringsMergeOutcome::Conflict`.
pub fn merge_xcstrings_3way(
    base: &str,
    ours: &str,
    theirs: &str,
) -> Result<XcstringsMergeOutcome, XcstringsError> {
    let base_root = parse_catalog(base, "base")?;
    let ours_root = parse_catalog(ours, "ours")?;
    let theirs_root = parse_catalog(theirs, "theirs")?;

    let mut conflicts: Vec<XcstringsConflict> = Vec::new();
    let mut merged_root = Map::new();

    // 1. Merge top-level metadata (`sourceLanguage`, `version`, and any extra top-level keys)
    let mut top_keys: BTreeSet<String> = BTreeSet::new();
    top_keys.extend(base_root.keys().cloned());
    top_keys.extend(ours_root.keys().cloned());
    top_keys.extend(theirs_root.keys().cloned());
    top_keys.remove("strings");

    for k in top_keys {
        let bv = base_root.get(&k).map(canonicalize_json);
        let ov = ours_root.get(&k).map(canonicalize_json);
        let tv = theirs_root.get(&k).map(canonicalize_json);

        if ov == tv {
            if let Some(v) = ov {
                merged_root.insert(k, v);
            }
        } else if ov == bv {
            if let Some(v) = tv {
                merged_root.insert(k, v);
            }
        } else if tv == bv {
            if let Some(v) = ov {
                merged_root.insert(k, v);
            }
        } else {
            conflicts.push(XcstringsConflict {
                kind: XcstringsConflictKind::CatalogHeaderDivergence,
                string_key: String::new(),
                locale: None,
                field: Some(k.clone()),
                base_value: bv.as_ref().map(json_summary),
                ours_value: ov.as_ref().map(json_summary),
                theirs_value: tv.as_ref().map(json_summary),
                description: format!("divergent edits to catalog top-level key `{k}`"),
            });
        }
    }

    // 2. Merge `strings` keyed by `string_key`, and within each entry `localizations` keyed by `locale_tag`
    let base_strings = base_root
        .get("strings")
        .and_then(Value::as_object)
        .expect("validated above");
    let ours_strings = ours_root
        .get("strings")
        .and_then(Value::as_object)
        .expect("validated above");
    let theirs_strings = theirs_root
        .get("strings")
        .and_then(Value::as_object)
        .expect("validated above");

    let mut all_string_keys: BTreeSet<String> = BTreeSet::new();
    all_string_keys.extend(base_strings.keys().cloned());
    all_string_keys.extend(ours_strings.keys().cloned());
    all_string_keys.extend(theirs_strings.keys().cloned());

    let mut merged_strings = Map::new();
    let mut stats = XcstringsMergeStats::default();

    for string_key in all_string_keys {
        let b_entry = base_strings.get(&string_key).map(canonicalize_json);
        let o_entry = ours_strings.get(&string_key).map(canonicalize_json);
        let t_entry = theirs_strings.get(&string_key).map(canonicalize_json);

        match (b_entry, o_entry, t_entry) {
            (None, Some(o), None) => {
                stats.keys_added += 1;
                stats.locales_merged += count_locales(&o);
                merged_strings.insert(string_key, o);
            }
            (None, None, Some(t)) => {
                stats.keys_added += 1;
                stats.locales_merged += count_locales(&t);
                merged_strings.insert(string_key, t);
            }
            (None, Some(o), Some(t)) => {
                stats.keys_added += 1;
                if o == t {
                    stats.locales_merged += count_locales(&o);
                    merged_strings.insert(string_key, o);
                } else if let (Some(om), Some(tm)) = (o.as_object(), t.as_object()) {
                    let empty = Map::new();
                    let merged = merge_string_entry_3way(
                        &string_key,
                        &empty,
                        om,
                        tm,
                        &mut stats,
                        &mut conflicts,
                    );
                    merged_strings.insert(string_key, Value::Object(merged));
                } else {
                    conflicts.push(XcstringsConflict {
                        kind: XcstringsConflictKind::MetadataDivergence,
                        string_key: string_key.clone(),
                        locale: None,
                        field: None,
                        base_value: None,
                        ours_value: Some(json_summary(&o)),
                        theirs_value: Some(json_summary(&t)),
                        description: format!(
                            "concurrently added string key `{string_key}` with incompatible types"
                        ),
                    });
                }
            }
            (Some(_), None, None) => {
                stats.keys_deleted += 1;
            }
            (Some(b), None, Some(t)) => {
                if b == t {
                    stats.keys_deleted += 1;
                } else {
                    conflicts.push(XcstringsConflict {
                        kind: XcstringsConflictKind::DeleteVsModify,
                        string_key: string_key.clone(),
                        locale: None,
                        field: None,
                        base_value: Some(json_summary(&b)),
                        ours_value: None,
                        theirs_value: Some(json_summary(&t)),
                        description: format!(
                            "string key `{string_key}` deleted on ours but modified on theirs"
                        ),
                    });
                }
            }
            (Some(b), Some(o), None) => {
                if b == o {
                    stats.keys_deleted += 1;
                } else {
                    conflicts.push(XcstringsConflict {
                        kind: XcstringsConflictKind::DeleteVsModify,
                        string_key: string_key.clone(),
                        locale: None,
                        field: None,
                        base_value: Some(json_summary(&b)),
                        ours_value: Some(json_summary(&o)),
                        theirs_value: None,
                        description: format!(
                            "string key `{string_key}` modified on ours but deleted on theirs"
                        ),
                    });
                }
            }
            (Some(b), Some(o), Some(t)) => {
                if o == t {
                    stats.locales_merged += count_locales(&o);
                    merged_strings.insert(string_key, o);
                } else if o == b {
                    stats.locales_merged += count_locales(&t);
                    merged_strings.insert(string_key, t);
                } else if t == b {
                    stats.locales_merged += count_locales(&o);
                    merged_strings.insert(string_key, o);
                } else if let (Some(bm), Some(om), Some(tm)) =
                    (b.as_object(), o.as_object(), t.as_object())
                {
                    let merged = merge_string_entry_3way(
                        &string_key,
                        bm,
                        om,
                        tm,
                        &mut stats,
                        &mut conflicts,
                    );
                    merged_strings.insert(string_key, Value::Object(merged));
                } else {
                    conflicts.push(XcstringsConflict {
                        kind: XcstringsConflictKind::MetadataDivergence,
                        string_key: string_key.clone(),
                        locale: None,
                        field: None,
                        base_value: Some(json_summary(&b)),
                        ours_value: Some(json_summary(&o)),
                        theirs_value: Some(json_summary(&t)),
                        description: format!(
                            "divergent edits to non-object string entry `{string_key}`"
                        ),
                    });
                }
            }
            (None, None, None) => {}
        }
    }

    if !conflicts.is_empty() {
        conflicts.sort();
        conflicts.dedup();
        return Ok(XcstringsMergeOutcome::Conflict(conflicts));
    }

    stats.total_keys = merged_strings.len();
    merged_root.insert("strings".to_string(), Value::Object(merged_strings));

    let style = detect_xcstrings_format_style(ours);
    let mut content = format_xcstrings_catalog(&merged_root, style)?;
    let trailing_newline = if ours.ends_with('\n') == theirs.ends_with('\n') {
        ours.ends_with('\n')
    } else if ours.ends_with('\n') == base.ends_with('\n') {
        theirs.ends_with('\n')
    } else {
        ours.ends_with('\n')
    };
    if trailing_newline {
        content.push('\n');
    }

    Ok(XcstringsMergeOutcome::Clean(XcstringsMergeResult {
        content,
        stats,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct XcstringsFormatStyle {
    /// Key-value separator: `" : "` (Xcode) or `": "` (standard JSON).
    colon_sep: &'static str,
    /// Whether empty objects/arrays use Xcode's `{\n\n<indent>}` / `[\n\n<indent>]` vs `{}` / `[]`.
    xcode_empty_containers: bool,
}

impl XcstringsFormatStyle {
    const XCODE: Self = Self {
        colon_sep: " : ",
        xcode_empty_containers: true,
    };

    const STANDARD_JSON: Self = Self {
        colon_sep: ": ",
        xcode_empty_containers: false,
    };
}

/// Detects whether an `.xcstrings` file uses Xcode's `" : "` separator style or standard JSON
/// `": "` style by scanning JSON string tokens outside literal values. Defaults to Xcode `" : "`
/// when ambiguous or empty.
fn detect_xcstrings_format_style(text: &str) -> XcstringsFormatStyle {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut spaced_colons = 0usize;
    let mut compact_colons = 0usize;
    let mut saw_xcode_empty = false;
    let mut saw_compact_empty = false;

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // Skip JSON string literal, respecting escapes.
                i += 1;
                let mut esc = false;
                while i < bytes.len() {
                    if esc {
                        esc = false;
                    } else if bytes[i] == b'\\' {
                        esc = true;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                // Check if this string is followed by a colon (i.e. an object key).
                let ws_start = i;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b':' {
                    if i > ws_start {
                        spaced_colons += 1;
                    } else {
                        compact_colons += 1;
                    }
                    i += 1;
                }
            }
            b'{' | b'[' => {
                let close = if bytes[i] == b'{' { b'}' } else { b']' };
                let mut j = i + 1;
                let mut newlines = 0usize;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    if bytes[j] == b'\n' {
                        newlines += 1;
                    }
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == close {
                    if newlines >= 2 {
                        saw_xcode_empty = true;
                    } else {
                        saw_compact_empty = true;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    if compact_colons > spaced_colons {
        XcstringsFormatStyle {
            colon_sep: XcstringsFormatStyle::STANDARD_JSON.colon_sep,
            xcode_empty_containers: saw_xcode_empty && !saw_compact_empty,
        }
    } else if spaced_colons > 0 {
        XcstringsFormatStyle {
            colon_sep: XcstringsFormatStyle::XCODE.colon_sep,
            xcode_empty_containers: !saw_compact_empty || saw_xcode_empty,
        }
    } else {
        XcstringsFormatStyle::XCODE
    }
}

/// Serializes a merged `.xcstrings` catalog using the detected formatting style (Xcode `" : "`
/// or standard JSON `": "`, 2-space indent, canonical top-level key order `sourceLanguage`,
/// `strings`, `version`, and deterministic sorted keys).
fn format_xcstrings_catalog(
    root: &Map<String, Value>,
    style: XcstringsFormatStyle,
) -> Result<String, XcstringsError> {
    const CANONICAL_TOP_KEYS: [&str; 3] = ["sourceLanguage", "strings", "version"];
    let mut ordered_keys: Vec<&str> = Vec::with_capacity(root.len());
    for key in CANONICAL_TOP_KEYS {
        if root.contains_key(key) {
            ordered_keys.push(key);
        }
    }
    let mut extra_keys: Vec<&str> = root
        .keys()
        .map(String::as_str)
        .filter(|k| !CANONICAL_TOP_KEYS.contains(k))
        .collect();
    extra_keys.sort_unstable();
    ordered_keys.extend(extra_keys);

    let mut out = String::new();
    write_xcstrings_object_with_keys(root, &ordered_keys, 0, style, &mut out)?;
    Ok(out)
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_xcstrings_object_with_keys(
    map: &Map<String, Value>,
    keys: &[&str],
    level: usize,
    style: XcstringsFormatStyle,
    out: &mut String,
) -> Result<(), XcstringsError> {
    if keys.is_empty() {
        if style.xcode_empty_containers {
            out.push_str("{\n\n");
            push_indent(out, level);
            out.push('}');
        } else {
            out.push_str("{}");
        }
        return Ok(());
    }
    out.push_str("{\n");
    for (idx, key) in keys.iter().enumerate() {
        push_indent(out, level + 1);
        let encoded_key =
            serde_json::to_string(key).map_err(|e| XcstringsError::InvalidCatalog {
                side: "merged",
                message: format!("failed to serialize xcstrings key: {e}"),
            })?;
        out.push_str(&encoded_key);
        out.push_str(style.colon_sep);
        if let Some(val) = map.get(*key) {
            write_xcstrings_value(val, level + 1, style, out)?;
        }
        if idx + 1 < keys.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, level);
    out.push('}');
    Ok(())
}

fn write_xcstrings_value(
    val: &Value,
    level: usize,
    style: XcstringsFormatStyle,
    out: &mut String,
) -> Result<(), XcstringsError> {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            write_xcstrings_object_with_keys(map, &keys, level, style, out)
        }
        Value::Array(items) => {
            if items.is_empty() {
                if style.xcode_empty_containers {
                    out.push_str("[\n\n");
                    push_indent(out, level);
                    out.push(']');
                } else {
                    out.push_str("[]");
                }
                return Ok(());
            }
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                push_indent(out, level + 1);
                write_xcstrings_value(item, level + 1, style, out)?;
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, level);
            out.push(']');
            Ok(())
        }
        scalar => {
            let encoded =
                serde_json::to_string(scalar).map_err(|e| XcstringsError::InvalidCatalog {
                    side: "merged",
                    message: format!("failed to serialize merged xcstrings: {e}"),
                })?;
            out.push_str(&encoded);
            Ok(())
        }
    }
}

fn count_locales(entry: &Value) -> usize {
    entry
        .get("localizations")
        .and_then(Value::as_object)
        .map_or(0, Map::len)
}

fn merge_string_entry_3way(
    string_key: &str,
    base: &Map<String, Value>,
    ours: &Map<String, Value>,
    theirs: &Map<String, Value>,
    stats: &mut XcstringsMergeStats,
    conflicts: &mut Vec<XcstringsConflict>,
) -> Map<String, Value> {
    let mut fields: BTreeSet<String> = BTreeSet::new();
    fields.extend(base.keys().cloned());
    fields.extend(ours.keys().cloned());
    fields.extend(theirs.keys().cloned());

    let mut out = Map::new();

    for field in fields {
        if field == "localizations" {
            let empty = Map::new();
            let b_locs = base
                .get("localizations")
                .and_then(Value::as_object)
                .unwrap_or(&empty);
            let o_locs = ours
                .get("localizations")
                .and_then(Value::as_object)
                .unwrap_or(&empty);
            let t_locs = theirs
                .get("localizations")
                .and_then(Value::as_object)
                .unwrap_or(&empty);

            let merged_locs =
                merge_localizations_3way(string_key, b_locs, o_locs, t_locs, conflicts);
            if !merged_locs.is_empty()
                || ours.contains_key("localizations")
                || theirs.contains_key("localizations")
            {
                stats.locales_merged += merged_locs.len();
                out.insert("localizations".to_string(), Value::Object(merged_locs));
            }
            continue;
        }

        let bv = base.get(&field);
        let ov = ours.get(&field);
        let tv = theirs.get(&field);

        if ov == tv {
            if let Some(v) = ov {
                out.insert(field, v.clone());
            }
        } else if ov == bv {
            if let Some(v) = tv {
                out.insert(field, v.clone());
            }
        } else if tv == bv {
            if let Some(v) = ov {
                out.insert(field, v.clone());
            }
        } else {
            let kind = if bv.is_some() && (ov.is_none() || tv.is_none()) {
                XcstringsConflictKind::DeleteVsModify
            } else {
                XcstringsConflictKind::MetadataDivergence
            };
            conflicts.push(XcstringsConflict {
                kind,
                string_key: string_key.to_string(),
                locale: None,
                field: Some(field.clone()),
                base_value: bv.map(json_summary),
                ours_value: ov.map(json_summary),
                theirs_value: tv.map(json_summary),
                description: format!(
                    "divergent edits to metadata field `{field}` on string key `{string_key}`"
                ),
            });
        }
    }

    out
}

fn merge_localizations_3way(
    string_key: &str,
    base: &Map<String, Value>,
    ours: &Map<String, Value>,
    theirs: &Map<String, Value>,
    conflicts: &mut Vec<XcstringsConflict>,
) -> Map<String, Value> {
    let mut locales: BTreeSet<String> = BTreeSet::new();
    locales.extend(base.keys().cloned());
    locales.extend(ours.keys().cloned());
    locales.extend(theirs.keys().cloned());

    let mut out = Map::new();

    for locale in locales {
        let bv = base.get(&locale);
        let ov = ours.get(&locale);
        let tv = theirs.get(&locale);

        if ov == tv {
            if let Some(v) = ov {
                out.insert(locale, v.clone());
            }
        } else if ov == bv {
            if let Some(v) = tv {
                out.insert(locale, v.clone());
            }
        } else if tv == bv {
            if let Some(v) = ov {
                out.insert(locale, v.clone());
            }
        } else {
            let kind = if bv.is_some() && (ov.is_none() || tv.is_none()) {
                XcstringsConflictKind::DeleteVsModify
            } else {
                XcstringsConflictKind::TranslationDivergence
            };
            conflicts.push(XcstringsConflict {
                kind,
                string_key: string_key.to_string(),
                locale: Some(locale.clone()),
                field: None,
                base_value: bv.map(json_summary),
                ours_value: ov.map(json_summary),
                theirs_value: tv.map(json_summary),
                description: format!(
                    "divergent translation for key `{string_key}` locale `{locale}`"
                ),
            });
        }
    }

    out
}
