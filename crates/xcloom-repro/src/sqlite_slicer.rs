#[cfg(test)]
mod tests;

use crate::scrubber::{
    is_numeric_secret_key, is_sensitive_header, is_sensitive_json_key, ScrubContext,
};
use anyhow::{bail, Context, Result};
use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// SQLite header `PRAGMA application_id` marker (`"XCLS"`) stamped on every verified slice.
pub const XCLOOM_SQLITE_SLICE_APP_ID: u32 = 0x5843_4C53;
/// Internal metadata table written into every verified SQLite slice produced by `slice_sqlite_database`.
pub const XCLOOM_SQLITE_SLICE_META_TABLE: &str = "_xcloom_repro_slice_meta";
const XCLOOM_SQLITE_SLICE_FORMAT_V1: &str = "xcloom-repro-slice-v1";

/// Default trailing time window (15 s) for bounded SQLite WAL/page-header snapshots.
pub const DEFAULT_SQLITE_WAL_SNAPSHOT_WINDOW_MS: i64 = 15_000;
/// Default maximum number of SQLite WAL/page-header snapshots retained in the ring buffer.
pub const DEFAULT_SQLITE_WAL_MAX_SNAPSHOTS: usize = 32;
/// Default maximum B-tree page headers inspected per SQLite snapshot.
pub const DEFAULT_SQLITE_MAX_PAGE_HEADERS: usize = 64;
/// Default maximum WAL frame headers inspected per SQLite snapshot.
pub const DEFAULT_SQLITE_MAX_WAL_FRAMES: usize = 128;

const SQLITE_FILE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_WAL_MAGIC_LE: u32 = 0x377f_0682;
const SQLITE_WAL_MAGIC_BE: u32 = 0x377f_0683;

/// Embeddable C99/C11 SQLite authorizer, statement trace, and update-hook helper.
///
/// Hosts compile this snippet into an app or test harness alongside `<sqlite3.h>`
/// to passively record touched `(table_name, rowid)` entries and expanded SQL
/// queries executed during the 15-second capture window without blocking or
/// mutating application queries.
pub static XCLOOM_SQLITE_TRACE_C: &str = include_str!("../runtime/sqlite_vfs_trace.c");

/// Recorded SQLite read set observed during the 15-second capture window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteReadSet {
    /// Explicit `(table_name -> sorted touched rowids)` map.
    pub tables: BTreeMap<String, BTreeSet<i64>>,
    /// Read-only `SELECT` statements observed during the window.
    #[serde(default)]
    pub recorded_queries: Vec<String>,
}

/// Canonical format string emitted by `sqlite_vfs_trace.c` (`xcloom_sqlite_vfs_flush_json`).
pub const XCLOOM_SQLITE_VFS_TRACE_FORMAT_V1: &str = "xcloom-sqlite-vfs-trace-v1";

/// One database entry inside an `xcloom-sqlite-vfs-trace-v1` JSON report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteVfsTraceDatabase {
    pub db_path: String,
    #[serde(default)]
    pub pages: Vec<u32>,
}

/// Passive SQLite VFS page-read trace written by `libXCLoomSqliteTrace.dylib` (`XCLOOM_SQLITE_TRACE_OUT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteVfsTraceReport {
    pub format: String,
    #[serde(default)]
    pub databases: Vec<SqliteVfsTraceDatabase>,
}

/// Decode a SQLite unsigned big-endian base-128 varint (1..=9 bytes).
fn read_sqlite_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val: u64 = 0;
    for (idx, &b) in buf.iter().take(9).enumerate() {
        if idx == 8 {
            val = (val << 8) | u64::from(b);
            return Some((val, 9));
        }
        val = (val << 7) | u64::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

/// Resolve a `xcloom-sqlite-vfs-trace-v1` JSON (from `libXCLoomSqliteTrace.dylib`) or a serialized
/// [`SqliteReadSet`] JSON into a [`SqliteReadSet`] for `source_path`.
///
/// For passive VFS page traces, walks each table's SQLite B-tree from `sqlite_master.rootpage`
/// read-only and extracts the exact integer `rowid`s stored on any touched leaf table page (`0x0d`).
pub fn read_set_from_vfs_trace_json(source_path: &Path, trace_json: &str) -> Result<SqliteReadSet> {
    if let Ok(trace) = serde_json::from_str::<SqliteVfsTraceReport>(trace_json)
        && trace.format == XCLOOM_SQLITE_VFS_TRACE_FORMAT_V1
    {
        let source_name = source_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let source_str = source_path.to_string_lossy();
        let mut matched_pages: BTreeSet<u32> = BTreeSet::new();
        let mut matched_any = false;
        for db in &trace.databases {
            let db_name = Path::new(&db.db_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if db.db_path == source_str || (!source_name.is_empty() && db_name == source_name) {
                matched_pages.extend(db.pages.iter().copied());
                matched_any = true;
            }
        }
        if !matched_any && trace.databases.len() == 1 {
            matched_pages.extend(trace.databases[0].pages.iter().copied());
        }
        return resolve_touched_pages_to_read_set(source_path, &matched_pages);
    }

    if let Ok(read_set) = serde_json::from_str::<SqliteReadSet>(trace_json) {
        return Ok(read_set);
    }

    bail!(
        "unrecognized SQLite trace JSON (expected format '{XCLOOM_SQLITE_VFS_TRACE_FORMAT_V1}' or SqliteReadSet JSON)"
    )
}

fn resolve_touched_pages_to_read_set(
    source_path: &Path,
    touched_pages: &BTreeSet<u32>,
) -> Result<SqliteReadSet> {
    let mut read_set = SqliteReadSet::new();
    if touched_pages.is_empty() {
        return Ok(read_set);
    }

    let mut file = open_file_readonly_nofollow(source_path)?;
    let mut hdr = [0u8; 100];
    file.read_exact(&mut hdr)
        .with_context(|| format!("reading SQLite header of {}", source_path.display()))?;
    let db_hdr = parse_sqlite_db_header(&hdr)?;
    let page_size = db_hdr.page_size as usize;
    let file_len = file
        .metadata()
        .with_context(|| format!("stat {}", source_path.display()))?
        .len();
    let total_pages = (file_len / (page_size as u64)) as u32;

    let conn = open_source_readonly(source_path)?;
    let mut stmt = conn.prepare(
        "SELECT name, rootpage FROM sqlite_master \
         WHERE type = 'table' AND rootpage IS NOT NULL AND rootpage > 0 ORDER BY name ASC",
    )?;
    let mut tables: Vec<(String, u32)> = Vec::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let rootpage: i64 = row.get(1)?;
        if name.starts_with("sqlite_") || name == XCLOOM_SQLITE_SLICE_META_TABLE || rootpage <= 0 {
            continue;
        }
        if let Ok(rp) = u32::try_from(rootpage) {
            tables.push((name, rp));
        }
    }
    drop(rows);
    drop(stmt);
    drop(conn);

    let mut page_buf = vec![0u8; page_size];
    for (table_name, rootpage) in tables {
        let mut stack = vec![rootpage];
        let mut visited = BTreeSet::new();
        while let Some(pg) = stack.pop() {
            if pg == 0 || pg > total_pages || !visited.insert(pg) {
                continue;
            }
            let file_off = u64::from(pg - 1) * (page_size as u64);
            file.seek(SeekFrom::Start(file_off))?;
            file.read_exact(&mut page_buf)?;

            let hdr_off = if pg == 1 { 100usize } else { 0usize };
            if hdr_off + 12 > page_size {
                continue;
            }
            let page_type = page_buf[hdr_off];
            let cell_count =
                u16::from_be_bytes([page_buf[hdr_off + 3], page_buf[hdr_off + 4]]) as usize;

            match page_type {
                0x05 => {
                    // Interior table B-tree page: 12-byte header, followed by 2-byte cell pointers.
                    let right_child = u32::from_be_bytes([
                        page_buf[hdr_off + 8],
                        page_buf[hdr_off + 9],
                        page_buf[hdr_off + 10],
                        page_buf[hdr_off + 11],
                    ]);
                    if right_child > 0 {
                        stack.push(right_child);
                    }
                    let ptr_base = hdr_off + 12;
                    for i in 0..cell_count {
                        let p_off = ptr_base + i * 2;
                        if p_off + 2 > page_size {
                            break;
                        }
                        let cell_off =
                            u16::from_be_bytes([page_buf[p_off], page_buf[p_off + 1]]) as usize;
                        if cell_off + 4 <= page_size {
                            let child = u32::from_be_bytes([
                                page_buf[cell_off],
                                page_buf[cell_off + 1],
                                page_buf[cell_off + 2],
                                page_buf[cell_off + 3],
                            ]);
                            if child > 0 {
                                stack.push(child);
                            }
                        }
                    }
                }
                0x0d => {
                    // Leaf table B-tree page: 8-byte header, cell = varint(payload_size) + varint(rowid) + payload.
                    if !touched_pages.contains(&pg) {
                        continue;
                    }
                    let ptr_base = hdr_off + 8;
                    for i in 0..cell_count {
                        let p_off = ptr_base + i * 2;
                        if p_off + 2 > page_size {
                            break;
                        }
                        let cell_off =
                            u16::from_be_bytes([page_buf[p_off], page_buf[p_off + 1]]) as usize;
                        if cell_off >= page_size {
                            continue;
                        }
                        if let Some((_, sz_len)) = read_sqlite_varint(&page_buf[cell_off..]) {
                            let rowid_off = cell_off + sz_len;
                            if rowid_off < page_size
                                && let Some((raw_rowid, _)) =
                                    read_sqlite_varint(&page_buf[rowid_off..])
                            {
                                read_set.record_rowid(&table_name, raw_rowid as i64);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(read_set)
}

impl SqliteReadSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_rowid(&mut self, table: impl Into<String>, rowid: i64) {
        self.tables.entry(table.into()).or_default().insert(rowid);
    }

    pub fn record_rowids(
        &mut self,
        table: impl Into<String>,
        rowids: impl IntoIterator<Item = i64>,
    ) {
        self.tables.entry(table.into()).or_default().extend(rowids);
    }

    pub fn record_query(&mut self, sql: impl Into<String>) {
        self.recorded_queries.push(sql.into());
    }

    pub fn is_empty(&self) -> bool {
        self.tables.is_empty() && self.recorded_queries.is_empty()
    }
}

/// Summary of a SQLite slice operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteSliceReport {
    pub source_bytes: u64,
    pub output_bytes: u64,
    pub tables_copied: Vec<String>,
    pub indexes_copied: Vec<String>,
    pub rows_copied: BTreeMap<String, usize>,
    pub total_rows_copied: usize,
    pub integrity_check: String,
}

#[derive(Debug, Clone)]
struct ColumnInfo {
    name: String,
    col_type: String,
    pk: i64,
    hidden: i64,
}

#[derive(Debug, Clone)]
struct TableSchema {
    ddl: String,
    insertable_columns: Vec<String>,
    insertable_col_types: Vec<String>,
    is_strict: bool,
    integer_pk_column: Option<String>,
    rowid_expr: Option<String>,
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn open_source_readonly(source_path: &Path) -> Result<Connection> {
    if !source_path.is_file() {
        bail!(
            "source SQLite database not found: {}",
            source_path.display()
        );
    }
    let conn = Connection::open_with_flags(
        source_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("open source SQLite database {}", source_path.display()))?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .context("enable PRAGMA query_only on source connection")?;
    Ok(conn)
}

fn inspect_table_schema(conn: &Connection, table_name: &str) -> Result<TableSchema> {
    if table_name.is_empty()
        || table_name.starts_with("sqlite_")
        || table_name == XCLOOM_SQLITE_SLICE_META_TABLE
    {
        bail!("invalid or internal SQLite table name `{table_name}`");
    }

    let ddl: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table_name],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("lookup DDL for table `{table_name}`"))?;

    let ddl = match ddl {
        Some(sql) => sql,
        None => bail!("table `{table_name}` not found in source database"),
    };

    let pragma_sql = format!("PRAGMA table_xinfo({})", quote_ident(table_name));
    let mut stmt = conn
        .prepare(&pragma_sql)
        .with_context(|| format!("inspect columns of `{table_name}`"))?;
    let cols: Vec<ColumnInfo> = stmt
        .query_map([], |row| {
            Ok(ColumnInfo {
                name: row.get(1)?,
                col_type: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                pk: row.get(5)?,
                hidden: row.get(6)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read table_xinfo for `{table_name}`"))?;

    if cols.is_empty() {
        bail!("table `{table_name}` has no columns");
    }

    let insertable_columns: Vec<String> = cols
        .iter()
        .filter(|c| c.hidden == 0)
        .map(|c| c.name.clone())
        .collect();
    let insertable_col_types: Vec<String> = cols
        .iter()
        .filter(|c| c.hidden == 0)
        .map(|c| c.col_type.clone())
        .collect();
    let is_strict = ddl.to_ascii_uppercase().contains("STRICT");

    let lower_col_names: BTreeSet<String> =
        cols.iter().map(|c| c.name.to_ascii_lowercase()).collect();

    // In SQLite, only a single-column `INTEGER PRIMARY KEY` (on a rowid table) aliases rowid.
    let pk_cols: Vec<&ColumnInfo> = cols.iter().filter(|c| c.pk > 0).collect();
    let candidate_int_pk =
        if pk_cols.len() == 1 && pk_cols[0].col_type.trim().eq_ignore_ascii_case("INTEGER") {
            Some(pk_cols[0].name.clone())
        } else {
            None
        };

    // Probe whether this table actually exposes an addressable rowid (rejects WITHOUT ROWID).
    let mut non_shadowed_rowid_alias = None;
    for alias in ["_rowid_", "rowid", "oid"] {
        if !lower_col_names.contains(alias) {
            let probe = format!("SELECT {alias} FROM {} LIMIT 0", quote_ident(table_name));
            if conn.prepare(&probe).is_ok() {
                non_shadowed_rowid_alias = Some(alias.to_string());
                break;
            }
        }
    }

    let (integer_pk_column, rowid_expr) = if let Some(int_pk) = candidate_int_pk {
        // Confirm it is not WITHOUT ROWID by checking either a free alias or probing _rowid_ if unshadowed.
        let is_without_rowid = ddl.to_ascii_uppercase().contains("WITHOUT ROWID");
        if is_without_rowid {
            (None, None)
        } else {
            let quoted_pk = quote_ident(&int_pk);
            (Some(int_pk), Some(quoted_pk))
        }
    } else {
        (None, non_shadowed_rowid_alias)
    };

    Ok(TableSchema {
        ddl,
        insertable_columns,
        insertable_col_types,
        is_strict,
        integer_pk_column,
        rowid_expr,
    })
}

/// Find top-level SQL keyword positions outside quotes and nested parentheses.
fn find_top_level_keyword(sql: &str, keyword: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let kw_len = keyword.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                if i + 1 < bytes.len() && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => {
                quote = Some(b);
                i += 1;
                continue;
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            b'(' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        if depth == 0 && i + kw_len <= bytes.len() {
            let prev_ok = i == 0 || !is_ident_char(bytes[i - 1]);
            let next_ok = i + kw_len == bytes.len() || !is_ident_char(bytes[i + kw_len]);
            if prev_ok && next_ok && sql[i..i + kw_len].eq_ignore_ascii_case(keyword) {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn rewrite_select_to_rowids(sql: &str, rowid_expr: &str) -> Option<String> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let select_pos = find_top_level_keyword(trimmed, "SELECT")?;
    if select_pos != 0 {
        return None;
    }
    // Reject top-level compound queries or GROUP BY clauses that cannot be projected directly to rowids.
    for forbidden in ["UNION", "INTERSECT", "EXCEPT", "GROUP"] {
        if find_top_level_keyword(trimmed, forbidden).is_some() {
            return None;
        }
    }
    let from_pos = find_top_level_keyword(trimmed, "FROM")?;
    if from_pos <= select_pos + 6 {
        return None;
    }
    let tail = &trimmed[from_pos..];
    Some(format!("SELECT DISTINCT {rowid_expr} {tail}"))
}

fn contains_top_level_semicolon(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                if i + 1 < bytes.len() && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => {
                quote = Some(b);
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            b';' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn load_rootpage_to_table_map(conn: &Connection) -> Result<BTreeMap<i64, String>> {
    let mut stmt = conn.prepare(
        "SELECT rootpage, tbl_name FROM sqlite_master WHERE rootpage IS NOT NULL AND rootpage > 0",
    )?;
    let mut map = BTreeMap::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let rootpage: i64 = row.get(0)?;
        let tbl_name: String = row.get(1)?;
        if !tbl_name.starts_with("sqlite_") {
            map.insert(rootpage, tbl_name);
        }
    }
    Ok(map)
}

fn resolve_recorded_queries(
    source_path: &Path,
    schema_conn: &Connection,
    queries: &[String],
    effective_tables: &mut BTreeMap<String, BTreeSet<i64>>,
) -> Result<()> {
    if queries.is_empty() {
        return Ok(());
    }

    let query_conn = open_source_readonly(source_path)?;
    let rootpage_to_table = load_rootpage_to_table_map(schema_conn)?;

    for raw_sql in queries {
        let sql = raw_sql.trim().trim_end_matches(';').trim();
        if sql.is_empty() {
            continue;
        }
        if contains_top_level_semicolon(sql) {
            bail!("recorded query `{raw_sql}` contains multiple SQL statements");
        }

        // Prepare on read-only query_only connection and verify SQLite classifies it as read-only.
        {
            let stmt = query_conn
                .prepare(sql)
                .with_context(|| format!("prepare recorded query `{sql}`"))?;
            if !stmt.readonly() {
                bail!("recorded query `{sql}` is not read-only");
            }
        }

        // Inspect SQLite VDBE bytecode (`EXPLAIN`) for `OpenRead` rootpages in main DB (p3 == 0).
        let explain_sql = format!("EXPLAIN {sql}");
        let mut tables_read = BTreeSet::<String>::new();
        {
            let mut explain_stmt = query_conn
                .prepare(&explain_sql)
                .with_context(|| format!("explain recorded query `{sql}`"))?;
            let mut rows = explain_stmt.query([])?;
            while let Some(row) = rows.next()? {
                let opcode: String = row.get(1)?;
                if opcode == "OpenRead" {
                    let rootpage: i64 = row.get(3)?;
                    let db_idx: i64 = row.get(4)?;
                    if db_idx == 0
                        && let Some(tbl) = rootpage_to_table.get(&rootpage)
                    {
                        tables_read.insert(tbl.clone());
                    }
                }
            }
        }

        if tables_read.is_empty() {
            continue;
        }
        if tables_read.len() > 1 {
            let names: Vec<String> = tables_read.into_iter().collect();
            bail!(
                "recorded query touches multiple tables ({}); record explicit (table_name, rowids) for multi-table joins",
                names.join(", ")
            );
        }

        let table_name = tables_read.into_iter().next().unwrap();
        let schema = inspect_table_schema(schema_conn, &table_name)?;
        let Some(rowid_expr) = schema.rowid_expr.as_deref() else {
            bail!(
                "table `{table_name}` is WITHOUT ROWID and cannot be sliced by integer rowid from recorded query"
            );
        };

        let rewritten = rewrite_select_to_rowids(sql, rowid_expr).with_context(|| {
            format!(
                "recorded query `{sql}` cannot be rewritten to a single-table rowid projection; provide explicit rowids"
            )
        })?;

        let mut stmt = query_conn
            .prepare(&rewritten)
            .with_context(|| format!("prepare rewritten rowid query `{rewritten}`"))?;
        if !stmt.readonly() {
            bail!("rewritten rowid query `{rewritten}` is not read-only");
        }
        let mut rows = stmt
            .query([])
            .with_context(|| format!("execute rewritten rowid query `{rewritten}`"))?;

        let entry = effective_tables.entry(table_name).or_default();
        while let Some(row) = rows.next()? {
            let rowid: i64 = row.get(0)?;
            entry.insert(rowid);
        }
    }

    Ok(())
}

fn scrub_sqlite_text_value(ctx: &ScrubContext, text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return ctx.scrub_json_str_if_valid(text);
    }
    ctx.scrub_string_or_url_value(text)
}

fn scrub_sqlite_cell(
    ctx: &ScrubContext,
    col_name: &str,
    col_type: &str,
    is_strict: bool,
    val: Value,
) -> Value {
    let sensitive_col = is_sensitive_json_key(col_name)
        || is_sensitive_header(col_name)
        || is_numeric_secret_key(col_name);
    if sensitive_col {
        return match val {
            Value::Null => Value::Null,
            Value::Text(s) => {
                if s.is_empty() {
                    Value::Text(s)
                } else {
                    Value::Text(ctx.redacted_token(&s))
                }
            }
            Value::Blob(b) => {
                if b.is_empty() {
                    Value::Blob(b)
                } else {
                    Value::Blob(ctx.redacted_token_bytes(&b).into_bytes())
                }
            }
            Value::Integer(n) => {
                if is_numeric_secret_key(col_name) {
                    Value::Integer(ctx.redacted_i64_same_digits(n))
                } else {
                    Value::Integer(n)
                }
            }
            Value::Real(f) => {
                if is_numeric_secret_key(col_name) {
                    let ct = col_type.trim().to_ascii_uppercase();
                    if is_strict && ct == "REAL" {
                        let mag = f.abs().trunc() as u64;
                        let r = ctx.redacted_u64_same_digits(mag) as f64;
                        Value::Real(if f.is_sign_negative() { -r } else { r })
                    } else {
                        Value::Text(ctx.redacted_token(&f.to_string()))
                    }
                } else {
                    Value::Real(f)
                }
            }
        };
    }

    match val {
        Value::Text(s) => Value::Text(scrub_sqlite_text_value(ctx, &s)),
        Value::Blob(b) => {
            if let Ok(s) = std::str::from_utf8(&b) {
                let scrubbed = scrub_sqlite_text_value(ctx, s);
                if scrubbed != s {
                    return Value::Blob(scrubbed.into_bytes());
                }
            }
            Value::Blob(b)
        }
        other => other,
    }
}

/// Verify that raw SQLite bytes are a scrubbed slice generated by `slice_sqlite_database`
/// (`xcloom repro slice-sqlite`), refusing raw unsliced databases.
pub fn verify_sliced_sqlite_bytes(label: &str, bytes: &[u8]) -> Result<()> {
    if bytes.len() < 100 || &bytes[..16] != b"SQLite format 3\0" {
        bail!(
            "refusing to pack `{label}`: not a valid sliced SQLite database (run `xcloom repro slice-sqlite` first)"
        );
    }
    let app_id = u32::from_be_bytes([bytes[68], bytes[69], bytes[70], bytes[71]]);
    if app_id != XCLOOM_SQLITE_SLICE_APP_ID {
        bail!(
            "refusing to pack raw unsliced SQLite database `{label}` (missing XCLoom slice marker): run `xcloom repro slice-sqlite` first to slice and scrub credentials"
        );
    }

    let scratch = tempfile::tempdir().context("create scratch dir to verify SQLite slice")?;
    let probe_path = scratch.path().join("verify_slice.sqlite");
    fs::write(&probe_path, bytes)
        .with_context(|| format!("write temporary SQLite slice for verification of `{label}`"))?;

    let conn = open_source_readonly(&probe_path)
        .with_context(|| format!("open SQLite slice `{label}` for verification"))?;

    let meta_table_exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [XCLOOM_SQLITE_SLICE_META_TABLE],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if meta_table_exists == 0 {
        bail!(
            "refusing to pack unsliced SQLite database `{label}` (missing `{XCLOOM_SQLITE_SLICE_META_TABLE}` metadata): run `xcloom repro slice-sqlite` first"
        );
    }

    let format_val: Option<String> = conn
        .query_row(
            &format!(
                "SELECT value FROM {} WHERE key = 'format'",
                quote_ident(XCLOOM_SQLITE_SLICE_META_TABLE)
            ),
            [],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("read slice format metadata from `{label}`"))?;
    let scrubbed_val: Option<String> = conn
        .query_row(
            &format!(
                "SELECT value FROM {} WHERE key = 'scrubbed'",
                quote_ident(XCLOOM_SQLITE_SLICE_META_TABLE)
            ),
            [],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("read slice scrubbed metadata from `{label}`"))?;

    if format_val.as_deref() != Some(XCLOOM_SQLITE_SLICE_FORMAT_V1)
        || scrubbed_val.as_deref() != Some("true")
    {
        bail!(
            "refusing to pack unverified SQLite database `{label}` (format={format_val:?}, scrubbed={scrubbed_val:?}): run `xcloom repro slice-sqlite` first"
        );
    }

    Ok(())
}

/// Verify that an on-disk SQLite file is a scrubbed slice generated by `xcloom repro slice-sqlite`.
pub fn verify_sliced_sqlite_file(path: &Path) -> Result<()> {
    let bytes = fs::read(path)
        .with_context(|| format!("read SQLite file {} for slice verification", path.display()))?;
    verify_sliced_sqlite_bytes(&path.display().to_string(), &bytes)
}

/// Slice a source SQLite database down to only the required DDL (`CREATE TABLE` / `CREATE INDEX`,
/// omitting triggers so excluded tables never leave dangling triggers) and only the touched rows,
/// scrubbing sensitive columns and embedded credentials, stamping verified slice metadata,
/// then running `VACUUM` and asserting `PRAGMA integrity_check == "ok"`.
pub fn slice_sqlite_database(
    source_path: &Path,
    output_path: &Path,
    read_set: &SqliteReadSet,
) -> Result<SqliteSliceReport> {
    let source_meta = fs::metadata(source_path)
        .with_context(|| format!("stat source SQLite database {}", source_path.display()))?;
    let source_bytes = source_meta.len();

    let src = open_source_readonly(source_path)?;
    let scrub_ctx = ScrubContext::new_random();

    let mut effective_tables = read_set.tables.clone();
    resolve_recorded_queries(
        source_path,
        &src,
        &read_set.recorded_queries,
        &mut effective_tables,
    )?;

    // Inspect and validate every requested table before creating the destination file.
    let mut schemas: BTreeMap<String, TableSchema> = BTreeMap::new();
    for (table_name, rowids) in &effective_tables {
        let schema = inspect_table_schema(&src, table_name)?;
        if !rowids.is_empty() && schema.rowid_expr.is_none() {
            bail!("table `{table_name}` is WITHOUT ROWID and cannot be sliced by integer rowid");
        }
        schemas.insert(table_name.clone(), schema);
    }

    // Collect CREATE INDEX statements belonging strictly to included tables (no triggers).
    let mut index_ddls: Vec<(String, String)> = Vec::new();
    if !schemas.is_empty() {
        let mut idx_stmt = src.prepare(
            "SELECT name, tbl_name, sql FROM sqlite_master \
             WHERE type = 'index' AND sql IS NOT NULL ORDER BY name ASC",
        )?;
        let mut rows = idx_stmt.query([])?;
        while let Some(row) = rows.next()? {
            let idx_name: String = row.get(0)?;
            let tbl_name: String = row.get(1)?;
            let sql: String = row.get(2)?;
            if schemas.contains_key(&tbl_name) {
                index_ddls.push((idx_name, sql));
            }
        }
    }

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }
    // Remove any pre-existing output file or WAL/SHM sidecars so no stale pages survive.
    for suffix in ["", "-wal", "-shm"] {
        let mut os = output_path.as_os_str().to_os_string();
        if !suffix.is_empty() {
            os.push(suffix);
        }
        let candidate = Path::new(&os);
        if candidate.exists() {
            fs::remove_file(candidate)
                .with_context(|| format!("remove stale output {}", candidate.display()))?;
        }
    }

    let mut dst = Connection::open(output_path).with_context(|| {
        format!(
            "create destination SQLite database {}",
            output_path.display()
        )
    })?;
    dst.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA journal_mode = MEMORY;")
        .context("configure destination SQLite connection")?;

    let mut rows_copied: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_rows_copied: usize = 0;

    {
        let tx = dst.transaction().context("begin destination transaction")?;

        for schema in schemas.values() {
            tx.execute_batch(&schema.ddl)
                .with_context(|| format!("replay table DDL: {}", schema.ddl))?;
        }

        for (table_name, rowids) in &effective_tables {
            let schema = &schemas[table_name];
            let mut copied_for_table = 0usize;

            if !rowids.is_empty() {
                let rowid_expr = schema
                    .rowid_expr
                    .as_deref()
                    .context("missing rowid expression for rowid table")?;

                let mut select_cols = Vec::with_capacity(schema.insertable_columns.len() + 1);
                let mut insert_cols = Vec::with_capacity(schema.insertable_columns.len() + 1);
                let prepend_rowid_col = schema.integer_pk_column.is_none();

                if prepend_rowid_col {
                    select_cols.push(rowid_expr.to_string());
                    insert_cols.push(rowid_expr.to_string());
                }
                for col in &schema.insertable_columns {
                    let q = quote_ident(col);
                    select_cols.push(q.clone());
                    insert_cols.push(q);
                }

                let bind_slots: Vec<String> = (1..=insert_cols.len())
                    .map(|idx| format!("?{idx}"))
                    .collect();
                let select_sql = format!(
                    "SELECT {} FROM {} WHERE {} = ?1",
                    select_cols.join(", "),
                    quote_ident(table_name),
                    rowid_expr
                );
                let insert_sql = format!(
                    "INSERT INTO {} ({}) VALUES ({})",
                    quote_ident(table_name),
                    insert_cols.join(", "),
                    bind_slots.join(", ")
                );

                let mut select_stmt = src
                    .prepare(&select_sql)
                    .with_context(|| format!("prepare source row select for `{table_name}`"))?;
                let mut insert_stmt = tx.prepare(&insert_sql).with_context(|| {
                    format!("prepare destination row insert for `{table_name}`")
                })?;

                let col_count = insert_cols.len();
                let user_col_offset = usize::from(prepend_rowid_col);
                for &rowid in rowids {
                    let maybe_values: Option<Vec<Value>> = select_stmt
                        .query_row([rowid], |row| {
                            let mut vals = Vec::with_capacity(col_count);
                            for idx in 0..col_count {
                                vals.push(row.get::<_, Value>(idx)?);
                            }
                            Ok(vals)
                        })
                        .optional()
                        .with_context(|| format!("read `{table_name}` rowid {rowid}"))?;

                    if let Some(values) = maybe_values {
                        let scrubbed_values: Vec<Value> = values
                            .into_iter()
                            .enumerate()
                            .map(|(idx, val)| {
                                if idx < user_col_offset {
                                    val
                                } else {
                                    let user_idx = idx - user_col_offset;
                                    let col_name = &schema.insertable_columns[user_idx];
                                    let col_type = &schema.insertable_col_types[user_idx];
                                    scrub_sqlite_cell(
                                        &scrub_ctx,
                                        col_name,
                                        col_type,
                                        schema.is_strict,
                                        val,
                                    )
                                }
                            })
                            .collect();
                        insert_stmt
                            .execute(params_from_iter(scrubbed_values.iter()))
                            .with_context(|| format!("insert `{table_name}` rowid {rowid}"))?;
                        copied_for_table += 1;
                    }
                }
            }

            rows_copied.insert(table_name.clone(), copied_for_table);
            total_rows_copied += copied_for_table;
        }

        for (idx_name, idx_sql) in &index_ddls {
            tx.execute_batch(idx_sql)
                .with_context(|| format!("replay index DDL `{idx_name}`"))?;
        }

        // Stamp verified slice metadata table inside the slice.
        tx.execute_batch(&format!(
            "CREATE TABLE {meta} (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
            meta = quote_ident(XCLOOM_SQLITE_SLICE_META_TABLE)
        ))
        .context("create XCLoom SQLite slice metadata table")?;
        let meta_insert = format!(
            "INSERT INTO {} (key, value) VALUES (?1, ?2)",
            quote_ident(XCLOOM_SQLITE_SLICE_META_TABLE)
        );
        tx.execute(&meta_insert, ["format", XCLOOM_SQLITE_SLICE_FORMAT_V1])?;
        tx.execute(&meta_insert, ["scrubbed", "true"])?;
        tx.execute(&meta_insert, ["sliced_by", "xcloom-repro"])?;

        tx.commit().context("commit sliced SQLite database")?;
    }

    dst.execute_batch(&format!(
        "PRAGMA application_id = {XCLOOM_SQLITE_SLICE_APP_ID}; PRAGMA journal_mode = DELETE; VACUUM;"
    ))
    .context("stamp application_id and compact sliced SQLite database with VACUUM")?;

    let integrity_rows: Vec<String> = {
        let mut stmt = dst.prepare("PRAGMA integrity_check;")?;
        let mapped = stmt.query_map([], |row| row.get::<_, String>(0))?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };
    if integrity_rows != ["ok"] {
        bail!(
            "sliced SQLite database failed PRAGMA integrity_check: {:?}",
            integrity_rows
        );
    }

    drop(dst);
    drop(src);

    let output_bytes = fs::metadata(output_path)
        .with_context(|| format!("stat sliced SQLite output {}", output_path.display()))?
        .len();

    Ok(SqliteSliceReport {
        source_bytes,
        output_bytes,
        tables_copied: schemas.keys().cloned().collect(),
        indexes_copied: index_ddls.into_iter().map(|(name, _)| name).collect(),
        rows_copied,
        total_rows_copied,
        integrity_check: "ok".to_string(),
    })
}

/// Slice a source SQLite database into an in-memory `.sqlite` byte vector ready for capsule packing.
pub fn slice_sqlite_to_bytes(
    source_path: &Path,
    read_set: &SqliteReadSet,
) -> Result<(Vec<u8>, SqliteSliceReport)> {
    let scratch = tempfile::tempdir().context("create scratch dir for SQLite slice")?;
    let out_path = scratch.path().join("slice.sqlite");
    let report = slice_sqlite_database(source_path, &out_path, read_set)?;
    let bytes = fs::read(&out_path)
        .with_context(|| format!("read sliced SQLite bytes {}", out_path.display()))?;
    Ok((bytes, report))
}

use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};

/// Parsed 100-byte SQLite database header metadata (zero row payload bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteDbHeaderSummary {
    pub page_size: u32,
    pub file_format_write_version: u8,
    pub file_format_read_version: u8,
    pub reserved_space_per_page: u8,
    pub file_change_counter: u32,
    pub database_size_pages: u32,
    pub first_freelist_trunk_page: u32,
    pub freelist_page_count: u32,
    pub schema_cookie: u32,
    pub schema_format: u32,
    pub text_encoding: u32,
    pub user_version: u32,
    pub application_id: u32,
    pub sqlite_version_number: u32,
    pub header_sha256: String,
    pub is_wal_mode: bool,
}

/// Structural B-tree header parsed from a single SQLite database page (8–12 bytes; no cell payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteBtreePageHeader {
    pub page_number: u32,
    pub page_type: u8,
    pub page_type_label: String,
    pub first_freeblock_offset: u16,
    pub cell_count: u16,
    pub cell_content_area_offset: u32,
    pub fragmented_free_bytes: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_most_pointer: Option<u32>,
}

/// Structural 24-byte WAL frame header metadata (zero row payload bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteWalFrameHeader {
    pub frame_index: u32,
    pub page_number: u32,
    pub db_size_after_commit_pages: u32,
    pub salt1: u32,
    pub salt2: u32,
    pub checksum1: u32,
    pub checksum2: u32,
    pub is_commit_frame: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_page_type: Option<u8>,
}

/// Bounded summary of a SQLite `-wal` sidecar header and active frame headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteWalHeaderSummary {
    pub wal_file_bytes: u64,
    pub magic: u32,
    pub format_version: u32,
    pub page_size: u32,
    pub checkpoint_sequence: u32,
    pub salt1: u32,
    pub salt2: u32,
    pub checksum1: u32,
    pub checksum2: u32,
    pub total_frames_in_file: usize,
    pub active_frames_matching_salt: usize,
    pub commit_frames_observed: usize,
    pub frames_truncated: bool,
    pub frames: Vec<SqliteWalFrameHeader>,
}

/// Read-only point-in-time SQLite database page-header and WAL frame-header snapshot.
///
/// Captures strictly structural file headers, B-tree page headers, and WAL frame headers without
/// reading or copying table cell payloads so user data and credentials never leak into snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteWalPageHeaderSnapshot {
    pub database_label: String,
    pub captured_at_unix_ms: i64,
    pub db_file_bytes: u64,
    pub db_header: SqliteDbHeaderSummary,
    pub total_pages_in_file: u32,
    pub page_headers_truncated: bool,
    pub page_headers: Vec<SqliteBtreePageHeader>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal: Option<SqliteWalHeaderSummary>,
}

fn open_file_readonly_nofollow(path: &Path) -> Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .with_context(|| format!("open SQLite artifact read-only: {}", path.display()))
}

fn parse_sqlite_db_header(buf: &[u8; 100]) -> Result<SqliteDbHeaderSummary> {
    if &buf[..16] != SQLITE_FILE_HEADER_MAGIC {
        bail!("invalid SQLite database header magic");
    }
    let raw_page_size = u16::from_be_bytes([buf[16], buf[17]]);
    let page_size = if raw_page_size == 1 {
        65_536u32
    } else {
        u32::from(raw_page_size)
    };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        bail!("invalid SQLite header page_size={page_size}");
    }
    let write_ver = buf[18];
    let read_ver = buf[19];
    let mut hasher = Sha256::new();
    hasher.update(buf);
    let header_sha256 = hex::encode(hasher.finalize());

    Ok(SqliteDbHeaderSummary {
        page_size,
        file_format_write_version: write_ver,
        file_format_read_version: read_ver,
        reserved_space_per_page: buf[20],
        file_change_counter: u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
        database_size_pages: u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]),
        first_freelist_trunk_page: u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]),
        freelist_page_count: u32::from_be_bytes([buf[36], buf[37], buf[38], buf[39]]),
        schema_cookie: u32::from_be_bytes([buf[40], buf[41], buf[42], buf[43]]),
        schema_format: u32::from_be_bytes([buf[44], buf[45], buf[46], buf[47]]),
        text_encoding: u32::from_be_bytes([buf[56], buf[57], buf[58], buf[59]]),
        user_version: u32::from_be_bytes([buf[60], buf[61], buf[62], buf[63]]),
        application_id: u32::from_be_bytes([buf[68], buf[69], buf[70], buf[71]]),
        sqlite_version_number: u32::from_be_bytes([buf[96], buf[97], buf[98], buf[99]]),
        header_sha256,
        is_wal_mode: write_ver == 2 || read_ver == 2,
    })
}

fn btree_page_type_label(page_type: u8) -> &'static str {
    match page_type {
        0x02 => "interior_index",
        0x05 => "interior_table",
        0x0a => "leaf_index",
        0x0d => "leaf_table",
        _ => "non_btree",
    }
}

fn is_known_btree_page_type(page_type: u8) -> bool {
    matches!(page_type, 0x02 | 0x05 | 0x0a | 0x0d)
}

fn parse_btree_page_header(page_number: u32, raw_header: &[u8; 12]) -> SqliteBtreePageHeader {
    let page_type = raw_header[0];
    let is_interior = matches!(page_type, 0x02 | 0x05);
    if !is_known_btree_page_type(page_type) {
        return SqliteBtreePageHeader {
            page_number,
            page_type,
            page_type_label: "non_btree".to_string(),
            first_freeblock_offset: 0,
            cell_count: 0,
            cell_content_area_offset: 0,
            fragmented_free_bytes: 0,
            right_most_pointer: None,
        };
    }
    let raw_cell_area = u16::from_be_bytes([raw_header[5], raw_header[6]]);
    let cell_content_area_offset = if raw_cell_area == 0 {
        65_536
    } else {
        u32::from(raw_cell_area)
    };
    let right_most_pointer = if is_interior {
        Some(u32::from_be_bytes([
            raw_header[8],
            raw_header[9],
            raw_header[10],
            raw_header[11],
        ]))
    } else {
        None
    };

    SqliteBtreePageHeader {
        page_number,
        page_type,
        page_type_label: btree_page_type_label(page_type).to_string(),
        first_freeblock_offset: u16::from_be_bytes([raw_header[1], raw_header[2]]),
        cell_count: u16::from_be_bytes([raw_header[3], raw_header[4]]),
        cell_content_area_offset,
        fragmented_free_bytes: raw_header[7],
        right_most_pointer,
    }
}

fn parse_wal_file(
    wal_path: &Path,
    max_wal_frames: usize,
) -> Result<Option<SqliteWalHeaderSummary>> {
    if !wal_path.exists() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(wal_path)
        .with_context(|| format!("stat SQLite WAL sidecar {}", wal_path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "SQLite WAL path {} is not a regular file",
            wal_path.display()
        );
    }
    let wal_file_bytes = meta.len();
    if wal_file_bytes < 32 {
        // Empty or truncated WAL sidecar (e.g. post-TRUNCATE checkpoint).
        return Ok(None);
    }

    let mut file = open_file_readonly_nofollow(wal_path)?;
    let mut wal_hdr = [0u8; 32];
    file.read_exact(&mut wal_hdr)
        .with_context(|| format!("read 32-byte WAL header from {}", wal_path.display()))?;

    let magic = u32::from_be_bytes([wal_hdr[0], wal_hdr[1], wal_hdr[2], wal_hdr[3]]);
    if magic != SQLITE_WAL_MAGIC_LE && magic != SQLITE_WAL_MAGIC_BE {
        bail!(
            "invalid SQLite WAL magic 0x{magic:08x} in {}",
            wal_path.display()
        );
    }
    let format_version = u32::from_be_bytes([wal_hdr[4], wal_hdr[5], wal_hdr[6], wal_hdr[7]]);
    let page_size = u32::from_be_bytes([wal_hdr[8], wal_hdr[9], wal_hdr[10], wal_hdr[11]]);
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        bail!(
            "invalid SQLite WAL page_size={page_size} in {}",
            wal_path.display()
        );
    }
    let checkpoint_sequence =
        u32::from_be_bytes([wal_hdr[12], wal_hdr[13], wal_hdr[14], wal_hdr[15]]);
    let salt1 = u32::from_be_bytes([wal_hdr[16], wal_hdr[17], wal_hdr[18], wal_hdr[19]]);
    let salt2 = u32::from_be_bytes([wal_hdr[20], wal_hdr[21], wal_hdr[22], wal_hdr[23]]);
    let checksum1 = u32::from_be_bytes([wal_hdr[24], wal_hdr[25], wal_hdr[26], wal_hdr[27]]);
    let checksum2 = u32::from_be_bytes([wal_hdr[28], wal_hdr[29], wal_hdr[30], wal_hdr[31]]);

    let frame_stride = 24u64 + u64::from(page_size);
    let total_frames_in_file = ((wal_file_bytes - 32) / frame_stride) as usize;
    let mut frames = Vec::with_capacity(total_frames_in_file.min(max_wal_frames));
    let mut active_frames_matching_salt = 0usize;
    let mut commit_frames_observed = 0usize;
    let mut frames_truncated = false;

    for idx in 0..total_frames_in_file {
        let frame_offset = 32u64 + (idx as u64) * frame_stride;
        file.seek(SeekFrom::Start(frame_offset))
            .with_context(|| format!("seek to WAL frame {} in {}", idx + 1, wal_path.display()))?;
        let mut fhdr = [0u8; 24];
        file.read_exact(&mut fhdr).with_context(|| {
            format!(
                "read WAL frame {} header in {}",
                idx + 1,
                wal_path.display()
            )
        })?;

        let page_number = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
        let db_size_after_commit_pages = u32::from_be_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]);
        let frame_salt1 = u32::from_be_bytes([fhdr[8], fhdr[9], fhdr[10], fhdr[11]]);
        let frame_salt2 = u32::from_be_bytes([fhdr[12], fhdr[13], fhdr[14], fhdr[15]]);
        if frame_salt1 != salt1 || frame_salt2 != salt2 {
            // Per SQLite WAL format, frames after the first salt mismatch belong to a prior cycle.
            break;
        }
        active_frames_matching_salt += 1;
        let is_commit_frame = db_size_after_commit_pages > 0;
        if is_commit_frame {
            commit_frames_observed += 1;
        }

        if frames.len() >= max_wal_frames {
            frames_truncated = true;
            continue;
        }

        // Read strictly the single B-tree page-type byte (never cell payloads).
        let type_byte_offset = if page_number == 1 {
            frame_offset + 24 + 100
        } else {
            frame_offset + 24
        };
        let mut page_type_buf = [0u8; 1];
        let payload_page_type = if type_byte_offset < frame_offset + frame_stride
            && file.seek(SeekFrom::Start(type_byte_offset)).is_ok()
            && file.read_exact(&mut page_type_buf).is_ok()
            && is_known_btree_page_type(page_type_buf[0])
        {
            Some(page_type_buf[0])
        } else {
            None
        };

        frames.push(SqliteWalFrameHeader {
            frame_index: (idx + 1) as u32,
            page_number,
            db_size_after_commit_pages,
            salt1: frame_salt1,
            salt2: frame_salt2,
            checksum1: u32::from_be_bytes([fhdr[16], fhdr[17], fhdr[18], fhdr[19]]),
            checksum2: u32::from_be_bytes([fhdr[20], fhdr[21], fhdr[22], fhdr[23]]),
            is_commit_frame,
            payload_page_type,
        });
    }

    Ok(Some(SqliteWalHeaderSummary {
        wal_file_bytes,
        magic,
        format_version,
        page_size,
        checkpoint_sequence,
        salt1,
        salt2,
        checksum1,
        checksum2,
        total_frames_in_file,
        active_frames_matching_salt,
        commit_frames_observed,
        frames_truncated,
        frames,
    }))
}

/// Capture a bounded, read-only SQLite database header, B-tree page-header, and `-wal`
/// frame-header snapshot without copying any table cell or payload bytes.
pub fn capture_sqlite_wal_page_header_snapshot(
    db_path: &Path,
    database_label: impl Into<String>,
    captured_at_unix_ms: i64,
    max_page_headers: usize,
    max_wal_frames: usize,
) -> Result<SqliteWalPageHeaderSnapshot> {
    let meta = fs::symlink_metadata(db_path)
        .with_context(|| format!("stat SQLite database {}", db_path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "SQLite database path {} is not a regular file",
            db_path.display()
        );
    }
    let db_file_bytes = meta.len();
    if db_file_bytes < 100 {
        bail!(
            "SQLite database {} too short ({db_file_bytes} bytes < 100-byte header)",
            db_path.display()
        );
    }

    let mut file = open_file_readonly_nofollow(db_path)?;
    let mut hdr_buf = [0u8; 100];
    file.read_exact(&mut hdr_buf)
        .with_context(|| format!("read 100-byte SQLite header from {}", db_path.display()))?;
    let db_header = parse_sqlite_db_header(&hdr_buf)?;

    let page_size_u64 = u64::from(db_header.page_size);
    let total_pages_in_file = (db_file_bytes / page_size_u64) as u32;
    let pages_to_read = (total_pages_in_file as usize).min(max_page_headers);
    let page_headers_truncated = (total_pages_in_file as usize) > pages_to_read;

    let mut page_headers = Vec::with_capacity(pages_to_read);
    for page_idx in 1..=(pages_to_read as u32) {
        let header_offset = if page_idx == 1 {
            100u64
        } else {
            u64::from(page_idx - 1) * page_size_u64
        };
        if header_offset + 12 > db_file_bytes {
            break;
        }
        file.seek(SeekFrom::Start(header_offset))
            .with_context(|| format!("seek to SQLite page {page_idx} header"))?;
        let mut raw = [0u8; 12];
        file.read_exact(&mut raw)
            .with_context(|| format!("read SQLite page {page_idx} header"))?;
        page_headers.push(parse_btree_page_header(page_idx, &raw));
    }

    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = Path::new(&wal_os);
    let wal = parse_wal_file(wal_path, max_wal_frames)?;

    Ok(SqliteWalPageHeaderSnapshot {
        database_label: database_label.into(),
        captured_at_unix_ms,
        db_file_bytes,
        db_header,
        total_pages_in_file,
        page_headers_truncated,
        page_headers,
        wal,
    })
}

/// Bounded sliding-window ring buffer of SQLite WAL and B-tree page-header snapshots.
#[derive(Debug, Clone)]
pub struct SqliteWalSnapshotRingBuffer {
    snapshots: VecDeque<SqliteWalPageHeaderSnapshot>,
    window_ms: i64,
    max_snapshots: usize,
    max_page_headers: usize,
    max_wal_frames: usize,
    latest_unix_ms: Option<i64>,
    dropped_count: u64,
}

impl Default for SqliteWalSnapshotRingBuffer {
    fn default() -> Self {
        Self::new(
            DEFAULT_SQLITE_WAL_SNAPSHOT_WINDOW_MS,
            DEFAULT_SQLITE_WAL_MAX_SNAPSHOTS,
            DEFAULT_SQLITE_MAX_PAGE_HEADERS,
            DEFAULT_SQLITE_MAX_WAL_FRAMES,
        )
    }
}

impl SqliteWalSnapshotRingBuffer {
    pub fn new(
        window_ms: i64,
        max_snapshots: usize,
        max_page_headers: usize,
        max_wal_frames: usize,
    ) -> Self {
        Self {
            snapshots: VecDeque::with_capacity(max_snapshots.min(64)),
            window_ms: window_ms.max(0),
            max_snapshots,
            max_page_headers,
            max_wal_frames,
            latest_unix_ms: None,
            dropped_count: 0,
        }
    }

    /// Capture a snapshot from `db_path` (and its `-wal` sidecar if present) and insert it into
    /// this ring buffer.
    pub fn capture_and_push(
        &mut self,
        db_path: &Path,
        database_label: impl Into<String>,
        captured_at_unix_ms: i64,
    ) -> Result<SqliteWalPageHeaderSnapshot> {
        let snap = capture_sqlite_wal_page_header_snapshot(
            db_path,
            database_label,
            captured_at_unix_ms,
            self.max_page_headers,
            self.max_wal_frames,
        )?;
        self.push(snap.clone());
        Ok(snap)
    }

    pub fn push(&mut self, snap: SqliteWalPageHeaderSnapshot) {
        if self.max_snapshots == 0 {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return;
        }
        let latest = self
            .latest_unix_ms
            .map_or(snap.captured_at_unix_ms, |prev| {
                prev.max(snap.captured_at_unix_ms)
            });
        self.latest_unix_ms = Some(latest);
        let cutoff = latest.saturating_sub(self.window_ms);

        if snap.captured_at_unix_ms < cutoff {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return;
        }

        if self
            .snapshots
            .back()
            .is_none_or(|last| snap.captured_at_unix_ms >= last.captured_at_unix_ms)
        {
            self.snapshots.push_back(snap);
        } else {
            let insert_idx = self
                .snapshots
                .iter()
                .position(|existing| existing.captured_at_unix_ms > snap.captured_at_unix_ms)
                .unwrap_or(self.snapshots.len());
            self.snapshots.insert(insert_idx, snap);
        }

        self.evict_with_cutoff(cutoff);
    }

    pub fn evict_before(&mut self, anchor_unix_ms: i64) {
        let latest = self
            .latest_unix_ms
            .map_or(anchor_unix_ms, |prev| prev.max(anchor_unix_ms));
        self.latest_unix_ms = Some(latest);
        let cutoff = latest.saturating_sub(self.window_ms);
        self.evict_with_cutoff(cutoff);
    }

    fn evict_with_cutoff(&mut self, cutoff: i64) {
        while let Some(front) = self.snapshots.front() {
            if front.captured_at_unix_ms < cutoff {
                self.snapshots.pop_front();
                self.dropped_count = self.dropped_count.saturating_add(1);
            } else {
                break;
            }
        }
        while self.snapshots.len() > self.max_snapshots {
            self.snapshots.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
    }

    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    pub fn snapshot(&self) -> Vec<SqliteWalPageHeaderSnapshot> {
        self.snapshots.iter().cloned().collect()
    }

    pub fn snapshot_at(&mut self, anchor_unix_ms: i64) -> Vec<SqliteWalPageHeaderSnapshot> {
        self.evict_before(anchor_unix_ms);
        self.snapshot()
    }
}
