//! Migration collision guard for SQL / GRDB numeric prefixes and SwiftData `Schema.Version` declarations.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Semantic version tuple from a SwiftData `Schema.Version(major, minor, patch)` declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SwiftDataVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SwiftDataVersion {
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for SwiftDataVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Schema.Version({}, {}, {})",
            self.major, self.minor, self.patch
        )
    }
}

/// How an SQL or GRDB numeric migration was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SqlMigrationSource {
    SqlFile,
    GrdbRegistration,
}

/// Discovered SQL or GRDB migration entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SqlMigrationEntry {
    pub prefix: u64,
    pub raw_identifier: String,
    pub source: SqlMigrationSource,
    pub root_index: usize,
    pub relative_path: String,
    pub display_path: String,
    pub line: Option<usize>,
    pub content_sha256: String,
}

/// Discovered SwiftData `Schema.Version(major, minor, patch)` declaration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SwiftDataVersionEntry {
    pub version: SwiftDataVersion,
    pub root_index: usize,
    pub relative_path: String,
    pub display_path: String,
    pub line: usize,
    pub occurrence_in_file: usize,
    pub content_sha256: String,
}

/// Collision found across SQL/GRDB migrations or SwiftData `Schema.Version` declarations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MigrationCollision {
    SqlPrefix {
        prefix: u64,
        entries: Vec<SqlMigrationEntry>,
    },
    SwiftDataVersion {
        version: SwiftDataVersion,
        entries: Vec<SwiftDataVersionEntry>,
    },
}

impl fmt::Display for MigrationCollision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SqlPrefix { prefix, entries } => {
                let names = entries
                    .iter()
                    .map(|e| e.display_path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "duplicate SQL/GRDB migration prefix {prefix}: {names}")
            }
            Self::SwiftDataVersion { version, entries } => {
                let locs = entries
                    .iter()
                    .map(|e| format!("{}:{}", e.display_path, e.line))
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "duplicate SwiftData {version}: {locs}")
            }
        }
    }
}

/// Complete migration scan report across one or more roots/branches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    pub sql_migrations: Vec<SqlMigrationEntry>,
    pub swiftdata_versions: Vec<SwiftDataVersionEntry>,
    pub collisions: Vec<MigrationCollision>,
}

impl MigrationReport {
    pub fn has_collisions(&self) -> bool {
        !self.collisions.is_empty()
    }
}

/// In-memory file descriptor for `detect_migration_collisions_in_memory`.
#[derive(Debug, Clone)]
pub struct MigrationFileInput {
    pub root_index: usize,
    pub relative_path: String,
    pub display_path: String,
    pub content: String,
}

impl MigrationFileInput {
    pub fn new(
        root_index: usize,
        relative_path: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        let rel = relative_path.into().replace('\\', "/");
        let display = if root_index == 0 {
            rel.clone()
        } else {
            format!("root[{root_index}]/{rel}")
        };
        Self {
            root_index,
            relative_path: rel,
            display_path: display,
            content: content.into(),
        }
    }
}

/// Extracts a normalized numeric prefix from an SQL/GRDB migration filename or identifier.
///
/// Matches patterns such as:
/// - `0015_a.sql` -> `Some(15)`
/// - `0015-create-users.sql` -> `Some(15)`
/// - `15.add_index.sql` -> `Some(15)`
/// - `v15_tokens.sql` / `V0015__tokens.sql` -> `Some(15)`
/// - `0015_add_users` / `v15_add_users` (GRDB `registerMigration` identifiers)
pub fn parse_sql_migration_prefix(name: &str) -> Option<u64> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stem = trimmed
        .strip_suffix(".sql")
        .or_else(|| trimmed.strip_suffix(".SQL"))
        .unwrap_or(trimmed);
    parse_numeric_migration_stem(stem)
}

fn parse_numeric_migration_stem(stem: &str) -> Option<u64> {
    let bytes = stem.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let start = if matches!(bytes[0], b'v' | b'V') {
        1
    } else {
        0
    };
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        return None;
    }
    if end < bytes.len() && !matches!(bytes[end], b'_' | b'-' | b'.') {
        return None;
    }
    stem[start..end].parse::<u64>().ok()
}

/// Scans one or more directories (e.g., a merged checkout or multiple branch directories) for:
/// 1. Duplicate numeric prefixes across SQL and GRDB migration files (`0015_a.sql` vs `0015_b.sql`,
///    `v15_*.sql`, and GRDB `registerMigration("...")` declarations).
/// 2. Duplicate SwiftData `Schema.Version(major, minor, patch)` declarations.
///
/// Identical untouched files shared at the same relative path across multiple root directories
/// are deduplicated so common base migrations do not produce false positives.
pub fn detect_migration_collisions<P: AsRef<Path>>(roots: &[P]) -> Result<MigrationReport> {
    let mut inputs = Vec::new();

    for (root_idx, root_ref) in roots.iter().enumerate() {
        let root = root_ref.as_ref();
        let canonical_root = fs::canonicalize(root)
            .with_context(|| format!("failed to access migration scan root {}", root.display()))?;
        if !canonical_root.is_dir() {
            bail!("migration scan root {} is not a directory", root.display());
        }
        collect_files_confined(&canonical_root, &canonical_root, root_idx, &mut inputs)?;
    }

    Ok(detect_migration_collisions_in_memory(&inputs))
}

fn collect_files_confined(
    root: &Path,
    dir: &Path,
    root_index: usize,
    out: &mut Vec<MigrationFileInput>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("failed to read directory {}", dir.display()))?
    {
        entries.push(entry?.path());
    }
    entries.sort();

    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(
            name,
            ".git" | ".build" | "DerivedData" | "node_modules" | "target"
        ) {
            continue;
        }

        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if meta.file_type().is_symlink() {
            let resolved = fs::canonicalize(&path)
                .with_context(|| format!("failed to resolve symlink {}", path.display()))?;
            if !resolved.starts_with(root) {
                bail!(
                    "symlink {} escapes migration scan root {}",
                    path.display(),
                    root.display()
                );
            }
            if resolved.is_dir() {
                continue;
            }
        }

        if meta.is_dir() {
            collect_files_confined(root, &path, root_index, out)?;
            continue;
        }

        let lower = name.to_ascii_lowercase();
        let is_sql = lower.ends_with(".sql");
        let is_swift = lower.ends_with(".swift");
        if !is_sql && !is_swift {
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes =
            fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
        let content = String::from_utf8_lossy(&bytes).into_owned();
        out.push(MigrationFileInput {
            root_index,
            relative_path: rel,
            display_path: path.display().to_string(),
            content,
        });
    }
    Ok(())
}

/// Runs SQL/GRDB and SwiftData migration collision detection over an in-memory set of files.
pub fn detect_migration_collisions_in_memory(files: &[MigrationFileInput]) -> MigrationReport {
    let mut sql_migrations: Vec<SqlMigrationEntry> = Vec::new();
    let mut swiftdata_versions: Vec<SwiftDataVersionEntry> = Vec::new();

    for file in files {
        let sha = sha256_hex(file.content.as_bytes());
        let file_name = file
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or(file.relative_path.as_str());
        let lower_name = file_name.to_ascii_lowercase();

        if lower_name.ends_with(".sql") {
            if let Some(prefix) = parse_sql_migration_prefix(file_name) {
                sql_migrations.push(SqlMigrationEntry {
                    prefix,
                    raw_identifier: file_name.to_string(),
                    source: SqlMigrationSource::SqlFile,
                    root_index: file.root_index,
                    relative_path: file.relative_path.clone(),
                    display_path: file.display_path.clone(),
                    line: None,
                    content_sha256: sha.clone(),
                });
            }
        } else if lower_name.ends_with(".swift") {
            // Check GRDB `registerMigration("0015_...")` / `registerMigration("v15_...")` calls
            for (line, id) in extract_grdb_register_migrations(&file.content) {
                if let Some(prefix) = parse_sql_migration_prefix(&id) {
                    sql_migrations.push(SqlMigrationEntry {
                        prefix,
                        raw_identifier: id,
                        source: SqlMigrationSource::GrdbRegistration,
                        root_index: file.root_index,
                        relative_path: file.relative_path.clone(),
                        display_path: file.display_path.clone(),
                        line: Some(line),
                        content_sha256: sha.clone(),
                    });
                }
            }

            // Check SwiftData `Schema.Version(major, minor, patch)` declarations
            for (idx, (line, version)) in extract_swiftdata_versions(&file.content)
                .into_iter()
                .enumerate()
            {
                swiftdata_versions.push(SwiftDataVersionEntry {
                    version,
                    root_index: file.root_index,
                    relative_path: file.relative_path.clone(),
                    display_path: file.display_path.clone(),
                    line,
                    occurrence_in_file: idx,
                    content_sha256: sha.clone(),
                });
            }
        }
    }

    sql_migrations.sort();
    swiftdata_versions.sort();

    let mut collisions = Vec::new();

    // Group SQL/GRDB migrations by numeric prefix and collapse identical shared-base files across roots
    let mut sql_by_prefix: BTreeMap<u64, Vec<SqlMigrationEntry>> = BTreeMap::new();
    for entry in &sql_migrations {
        sql_by_prefix
            .entry(entry.prefix)
            .or_default()
            .push(entry.clone());
    }
    for (prefix, group) in sql_by_prefix {
        let mut logical: Vec<SqlMigrationEntry> = Vec::new();
        let mut seen_cross_root: BTreeSet<(String, SqlMigrationSource, String, String)> =
            BTreeSet::new();
        let mut seen_same_root: BTreeSet<(usize, String, Option<usize>, String)> = BTreeSet::new();

        for entry in group {
            let same_root_key = (
                entry.root_index,
                entry.relative_path.clone(),
                entry.line,
                entry.raw_identifier.clone(),
            );
            if !seen_same_root.insert(same_root_key) {
                continue;
            }
            let logical_key = (
                entry.relative_path.clone(),
                entry.source,
                entry.raw_identifier.clone(),
                entry.content_sha256.clone(),
            );
            // If identical migration appears in a different root (unchanged from common base), collapse it.
            // If two distinct occurrences appear in the SAME root (e.g., duplicate registerMigration in one file), keep both.
            let is_cross_root_duplicate = !seen_cross_root.insert(logical_key)
                && logical.iter().any(|prev| {
                    prev.root_index != entry.root_index
                        && prev.relative_path == entry.relative_path
                        && prev.content_sha256 == entry.content_sha256
                        && prev.raw_identifier == entry.raw_identifier
                });
            if !is_cross_root_duplicate {
                logical.push(entry);
            }
        }

        if logical.len() > 1 {
            collisions.push(MigrationCollision::SqlPrefix {
                prefix,
                entries: logical,
            });
        }
    }

    // Group SwiftData Schema.Version declarations and collapse identical shared-base files across roots
    let mut sd_by_version: BTreeMap<SwiftDataVersion, Vec<SwiftDataVersionEntry>> = BTreeMap::new();
    for entry in &swiftdata_versions {
        sd_by_version
            .entry(entry.version)
            .or_default()
            .push(entry.clone());
    }
    for (version, group) in sd_by_version {
        let mut logical: Vec<SwiftDataVersionEntry> = Vec::new();
        for entry in group {
            let is_unchanged_shared_base = logical.iter().any(|prev| {
                prev.root_index != entry.root_index
                    && prev.relative_path == entry.relative_path
                    && prev.occurrence_in_file == entry.occurrence_in_file
                    && prev.content_sha256 == entry.content_sha256
            });
            if !is_unchanged_shared_base {
                logical.push(entry);
            }
        }

        if logical.len() > 1 {
            collisions.push(MigrationCollision::SwiftDataVersion {
                version,
                entries: logical,
            });
        }
    }

    MigrationReport {
        sql_migrations,
        swiftdata_versions,
        collisions,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------------------
// Swift Lexical Scanner (comment- and string-literal-aware)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum SwiftTokenKind {
    Ident(String),
    Int(u64),
    StringLit(String),
    Punct(char),
}

#[derive(Debug, Clone)]
struct SwiftToken {
    kind: SwiftTokenKind,
    line: usize,
}

fn lex_swift_source(src: &str) -> Vec<SwiftToken> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();

    while pos < len {
        let b = bytes[pos];

        // Whitespace
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            pos += 1;
            continue;
        }

        // Line comment `// ...`
        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'/' {
            pos += 2;
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }

        // Nested Swift block comment `/* ... /* ... */ ... */`
        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
            pos += 2;
            let mut depth = 1usize;
            while pos < len && depth > 0 {
                if bytes[pos] == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
                    depth += 1;
                    pos += 2;
                } else if bytes[pos] == b'*' && pos + 1 < len && bytes[pos + 1] == b'/' {
                    depth -= 1;
                    pos += 2;
                } else {
                    if bytes[pos] == b'\n' {
                        line += 1;
                    }
                    pos += 1;
                }
            }
            continue;
        }

        // Raw string literal `#"..."#` / `##"""..."""##`
        if b == b'#' {
            let mut hash_count = 0usize;
            let mut scan = pos;
            while scan < len && bytes[scan] == b'#' {
                hash_count += 1;
                scan += 1;
            }
            if scan < len && bytes[scan] == b'"' {
                let start_line = line;
                let (s, new_pos, new_line) = scan_swift_string(src, scan, hash_count, line);
                tokens.push(SwiftToken {
                    kind: SwiftTokenKind::StringLit(s),
                    line: start_line,
                });
                pos = new_pos;
                line = new_line;
                continue;
            }
            pos += 1;
            continue;
        }

        // Standard or multiline string literal `"..."` / `"""..."""`
        if b == b'"' {
            let start_line = line;
            let (s, new_pos, new_line) = scan_swift_string(src, pos, 0, line);
            tokens.push(SwiftToken {
                kind: SwiftTokenKind::StringLit(s),
                line: start_line,
            });
            pos = new_pos;
            line = new_line;
            continue;
        }

        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = pos;
            while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                pos += 1;
            }
            tokens.push(SwiftToken {
                kind: SwiftTokenKind::Ident(src[start..pos].to_string()),
                line,
            });
            continue;
        }

        // Integer literal (supports Swift `_` digit separators)
        if b.is_ascii_digit() {
            let start = pos;
            while pos < len && (bytes[pos].is_ascii_digit() || bytes[pos] == b'_') {
                pos += 1;
            }
            let cleaned: String = src[start..pos].chars().filter(|&c| c != '_').collect();
            if let Ok(val) = cleaned.parse::<u64>() {
                tokens.push(SwiftToken {
                    kind: SwiftTokenKind::Int(val),
                    line,
                });
            }
            continue;
        }

        // Punctuation relevant to declarations
        if matches!(b, b'.' | b'(' | b')' | b',' | b':' | b'=') {
            tokens.push(SwiftToken {
                kind: SwiftTokenKind::Punct(b as char),
                line,
            });
            pos += 1;
            continue;
        }

        // Advance past any other UTF-8 char safely
        let ch = src[pos..].chars().next().unwrap_or(' ');
        pos += ch.len_utf8();
    }

    tokens
}

fn scan_swift_string(
    src: &str,
    quote_pos: usize,
    hashes: usize,
    mut line: usize,
) -> (String, usize, usize) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let is_multiline =
        quote_pos + 2 < len && bytes[quote_pos + 1] == b'"' && bytes[quote_pos + 2] == b'"';
    let mut pos = if is_multiline {
        quote_pos + 3
    } else {
        quote_pos + 1
    };
    let mut out = String::new();

    while pos < len {
        // Check escape sequence: `\` followed by `hashes` `#` characters
        if bytes[pos] == b'\\' {
            let mut h_idx = 0usize;
            while h_idx < hashes && pos + 1 + h_idx < len && bytes[pos + 1 + h_idx] == b'#' {
                h_idx += 1;
            }
            if h_idx == hashes && pos + 1 + hashes < len {
                let esc = bytes[pos + 1 + hashes];
                if esc == b'\n' {
                    line += 1;
                }
                match esc {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    other => out.push(other as char),
                }
                pos += 2 + hashes;
                continue;
            }
        }

        // Check closing delimiter
        if is_multiline {
            if pos + 2 + hashes < len
                && bytes[pos] == b'"'
                && bytes[pos + 1] == b'"'
                && bytes[pos + 2] == b'"'
                && bytes[pos + 3..pos + 3 + hashes].iter().all(|&c| c == b'#')
            {
                return (out, pos + 3 + hashes, line);
            }
        } else if bytes[pos] == b'"'
            && pos + hashes < len
            && bytes[pos + 1..pos + 1 + hashes].iter().all(|&c| c == b'#')
        {
            return (out, pos + 1 + hashes, line);
        }

        if bytes[pos] == b'\n' {
            line += 1;
        }
        let ch = src[pos..].chars().next().unwrap_or(' ');
        out.push(ch);
        pos += ch.len_utf8();
    }

    (out, pos, line)
}

/// Extracts `(line, version)` for all SwiftData `Schema.Version(major, minor, patch)` calls
/// (and `versionIdentifier: Schema.Version = .init(major, minor, patch)`).
pub fn extract_swiftdata_versions(src: &str) -> Vec<(usize, SwiftDataVersion)> {
    let tokens = lex_swift_source(src);
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        // Pattern 1: `Schema . Version ( [major:] M , [minor:] m , [patch:] p )`
        if matches!(&tokens[i].kind, SwiftTokenKind::Ident(s) if s == "Schema")
            && i + 3 < tokens.len()
            && tokens[i + 1].kind == SwiftTokenKind::Punct('.')
            && matches!(&tokens[i + 2].kind, SwiftTokenKind::Ident(s) if s == "Version")
            && tokens[i + 3].kind == SwiftTokenKind::Punct('(')
        {
            let line = tokens[i].line;
            if let Some((ver, next_idx)) = parse_version_args(&tokens, i + 4) {
                out.push((line, ver));
                i = next_idx;
                continue;
            }
        }

        // Pattern 2: `versionIdentifier : Schema . Version = . init ( M , m , p )`
        if matches!(&tokens[i].kind, SwiftTokenKind::Ident(s) if s == "versionIdentifier")
            && i + 7 < tokens.len()
            && tokens[i + 1].kind == SwiftTokenKind::Punct(':')
            && matches!(&tokens[i + 2].kind, SwiftTokenKind::Ident(s) if s == "Schema")
            && tokens[i + 3].kind == SwiftTokenKind::Punct('.')
            && matches!(&tokens[i + 4].kind, SwiftTokenKind::Ident(s) if s == "Version")
            && tokens[i + 5].kind == SwiftTokenKind::Punct('=')
            && tokens[i + 6].kind == SwiftTokenKind::Punct('.')
            && matches!(&tokens[i + 7].kind, SwiftTokenKind::Ident(s) if s == "init")
            && i + 8 < tokens.len()
            && tokens[i + 8].kind == SwiftTokenKind::Punct('(')
        {
            let line = tokens[i].line;
            if let Some((ver, next_idx)) = parse_version_args(&tokens, i + 9) {
                out.push((line, ver));
                i = next_idx;
                continue;
            }
        }

        i += 1;
    }

    out
}

fn parse_version_args(tokens: &[SwiftToken], start: usize) -> Option<(SwiftDataVersion, usize)> {
    let (major, mut idx) = parse_one_version_arg(tokens, start, "major")?;
    if tokens.get(idx)?.kind != SwiftTokenKind::Punct(',') {
        return None;
    }
    idx += 1;

    let (minor, mut idx) = parse_one_version_arg(tokens, idx, "minor")?;
    if tokens.get(idx)?.kind != SwiftTokenKind::Punct(',') {
        return None;
    }
    idx += 1;

    let (patch, idx) = parse_one_version_arg(tokens, idx, "patch")?;
    if tokens.get(idx)?.kind != SwiftTokenKind::Punct(')') {
        return None;
    }
    Some((SwiftDataVersion::new(major, minor, patch), idx + 1))
}

fn parse_one_version_arg(
    tokens: &[SwiftToken],
    mut idx: usize,
    expected_label: &str,
) -> Option<(u64, usize)> {
    if matches!(&tokens.get(idx)?.kind, SwiftTokenKind::Ident(lbl) if lbl == expected_label)
        && tokens
            .get(idx + 1)
            .is_some_and(|t| t.kind == SwiftTokenKind::Punct(':'))
    {
        idx += 2;
    }
    match tokens.get(idx)?.kind {
        SwiftTokenKind::Int(v) => Some((v, idx + 1)),
        _ => None,
    }
}

/// Extracts `(line, migration_id)` from GRDB `registerMigration("...")` calls in Swift files.
pub fn extract_grdb_register_migrations(src: &str) -> Vec<(usize, String)> {
    let tokens = lex_swift_source(src);
    let mut out = Vec::new();
    let mut i = 0usize;

    while i + 2 < tokens.len() {
        if matches!(&tokens[i].kind, SwiftTokenKind::Ident(s) if s == "registerMigration")
            && tokens[i + 1].kind == SwiftTokenKind::Punct('(')
        {
            let line = tokens[i].line;
            if let SwiftTokenKind::StringLit(id) = &tokens[i + 2].kind {
                out.push((line, id.clone()));
                i += 3;
                continue;
            }
        }
        i += 1;
    }

    out
}
