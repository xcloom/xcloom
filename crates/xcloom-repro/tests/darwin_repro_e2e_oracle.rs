#![cfg(target_os = "macos")]

use rusqlite::Connection;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_repro::{
    compile_repro_shim_dylib, materialize_repro_sandbox, seal_capsule,
    serialize_scrubbed_plaintext, slice_sqlite_database, unseal_capsule, BreadcrumbRingBuffer,
    ExchangeBody, KeychainShadowManifest, NetworkExchange, RawKeychainItem, ReplayServer,
    ReproCapsulePayload, SqliteReadSet, SseFrame, UiBreadcrumb, VirtualClockSpec,
    KEYCHAIN_SHADOW_PREFIX, REPRO_MISS_HEADER, XCLOOM_SQLITE_TRACE_C,
};

const SWIFT_REPRO_CLIENT_SRC: &str = r#"
import Darwin
import Foundation
import SQLite3

typealias LookupKeychainFn = @convention(c) (
    UnsafePointer<CChar>,
    UnsafePointer<CChar>,
    UnsafePointer<CChar>?,
    UnsafeMutablePointer<CChar>,
    Int
) -> Int32

func formatUTCDate(_ sec: time_t) -> (date: String, iso: String) {
    var t = sec
    var tmVal = tm()
    gmtime_r(&t, &tmVal)
    let year = Int(tmVal.tm_year) + 1900
    let month = Int(tmVal.tm_mon) + 1
    let day = Int(tmVal.tm_mday)
    let hour = Int(tmVal.tm_hour)
    let minute = Int(tmVal.tm_min)
    let second = Int(tmVal.tm_sec)
    let dateStr = String(format: "%04d-%02d-%02d", year, month, day)
    let isoStr = String(format: "%04d-%02d-%02dT%02d:%02d:%02dZ", year, month, day, hour, minute, second)
    return (dateStr, isoStr)
}

func httpGetSync(urlString: String, authHeader: String) -> (status: Int, headers: [String: String], body: String) {
    guard let url = URL(string: urlString) else {
        fputs("invalid url: \(urlString)\n", stderr)
        exit(2)
    }
    let config = URLSessionConfiguration.ephemeral
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.httpAdditionalHeaders = [:]
    let session = URLSession(configuration: config)
    defer { session.invalidateAndCancel() }

    var req = URLRequest(url: url)
    req.httpMethod = "GET"
    req.setValue(authHeader, forHTTPHeaderField: "Authorization")

    let sem = DispatchSemaphore(value: 0)
    var outStatus = -1
    var outHeaders: [String: String] = [:]
    var outBody = ""
    var outErr: Error?

    let task = session.dataTask(with: req) { data, response, error in
        defer { sem.signal() }
        if let error = error {
            outErr = error
            return
        }
        if let http = response as? HTTPURLResponse {
            outStatus = http.statusCode
            for (k, v) in http.allHeaderFields {
                outHeaders[String(describing: k).lowercased()] = String(describing: v)
            }
        }
        if let data = data {
            outBody = String(data: data, encoding: .utf8) ?? ""
        }
    }
    task.resume()
    sem.wait()

    if let err = outErr {
        fputs("http request failed for \(urlString): \(err)\n", stderr)
        exit(3)
    }
    return (outStatus, outHeaders, outBody)
}

// 1. Query interposed gettimeofday and clock_gettime(CLOCK_REALTIME).
var tv = timeval()
guard gettimeofday(&tv, nil) == 0 else {
    fputs("gettimeofday failed\n", stderr)
    exit(4)
}
var ts = timespec()
guard clock_gettime(CLOCK_REALTIME, &ts) == 0 else {
    fputs("clock_gettime(CLOCK_REALTIME) failed\n", stderr)
    exit(5)
}
let gtodFmt = formatUTCDate(tv.tv_sec)
let clkFmt = formatUTCDate(ts.tv_sec)

// 2. Look up the Keychain shadow placeholder via libXCLoomReproShim.dylib.
let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
guard let sym = dlsym(rtldDefault, "xcloom_repro_lookup_keychain_shadow") else {
    fputs("dlsym(xcloom_repro_lookup_keychain_shadow) returned nil\n", stderr)
    exit(6)
}
let lookupFn = unsafeBitCast(sym, to: LookupKeychainFn.self)
var shadowBuf = [CChar](repeating: 0, count: 256)
let lookupRc: Int32 = "com.xcloom.oracle".withCString { svc in
    "founder-account".withCString { acct in
        "TEAM.com.xcloom.shared".withCString { grp in
            lookupFn(svc, acct, grp, &shadowBuf, shadowBuf.count)
        }
    }
}
guard lookupRc == 0 else {
    fputs("xcloom_repro_lookup_keychain_shadow failed with rc=\(lookupRc)\n", stderr)
    exit(7)
}
let shadowToken = String(cString: shadowBuf)

// 3. Query sliced SQLite database from materialized sandbox.
guard let sandboxDir = ProcessInfo.processInfo.environment["XCLOOM_REPRO_SANDBOX_DIR"] else {
    fputs("missing XCLOOM_REPRO_SANDBOX_DIR\n", stderr)
    exit(8)
}
let dbPath = (sandboxDir as NSString).appendingPathComponent("sqlite/notes.sqlite")
var db: OpaquePointer?
guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let handle = db else {
    fputs("sqlite3_open_v2 failed for \(dbPath)\n", stderr)
    exit(9)
}
defer { sqlite3_close(handle) }

var countStmt: OpaquePointer?
guard sqlite3_prepare_v2(handle, "SELECT COUNT(*) FROM notes", -1, &countStmt, nil) == SQLITE_OK else {
    fputs("prepare COUNT failed\n", stderr)
    exit(10)
}
var sqliteCount: Int64 = -1
if sqlite3_step(countStmt) == SQLITE_ROW {
    sqliteCount = sqlite3_column_int64(countStmt, 0)
}
sqlite3_finalize(countStmt)

var rowsStmt: OpaquePointer?
guard sqlite3_prepare_v2(handle, "SELECT id, title, body FROM notes ORDER BY id ASC", -1, &rowsStmt, nil) == SQLITE_OK else {
    fputs("prepare SELECT notes failed\n", stderr)
    exit(11)
}
var queriedRows: [[String: Any]] = []
while sqlite3_step(rowsStmt) == SQLITE_ROW {
    let rowId = sqlite3_column_int64(rowsStmt, 0)
    let title = String(cString: sqlite3_column_text(rowsStmt, 1))
    let body = String(cString: sqlite3_column_text(rowsStmt, 2))
    queriedRows.append(["id": rowId, "title": title, "body": body])
}
sqlite3_finalize(rowsStmt)

// 4. Call local ReplayServer with ONLY the Keychain shadow placeholder token.
guard let baseURL = ProcessInfo.processInfo.environment["XCLOOM_REPRO_BASE_URL"] else {
    fputs("missing XCLOOM_REPRO_BASE_URL\n", stderr)
    exit(12)
}
let authHeader = "Bearer \(shadowToken)"
let profile = httpGetSync(urlString: "\(baseURL)/v1/profile", authHeader: authHeader)
let sse = httpGetSync(urlString: "\(baseURL)/v1/events/stream", authHeader: authHeader)
let miss = httpGetSync(urlString: "\(baseURL)/v1/unrecorded-endpoint", authHeader: authHeader)

let report: [String: Any] = [
    "gettimeofday_sec": Int64(tv.tv_sec),
    "gettimeofday_date": gtodFmt.date,
    "gettimeofday_iso": gtodFmt.iso,
    "clock_gettime_sec": Int64(ts.tv_sec),
    "clock_gettime_date": clkFmt.date,
    "clock_gettime_iso": clkFmt.iso,
    "shadow_token": shadowToken,
    "sqlite_count": sqliteCount,
    "sqlite_rows": queriedRows,
    "profile_status": profile.status,
    "profile_body": profile.body,
    "sse_status": sse.status,
    "sse_content_type": sse.headers["content-type"] ?? "",
    "sse_body": sse.body,
    "miss_status": miss.status,
    "miss_header": miss.headers["x-xcloom-repro-miss"] ?? "",
]

let jsonData = try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
FileHandle.standardOutput.write(jsonData)
"#;

struct CompiledDarwinFixtures {
    _dir: TempDir,
    shim_dylib: PathBuf,
    swift_client_bin: PathBuf,
    sqlite_trace_bin: PathBuf,
}

const C_SQLITE_TRACE_DRIVER_SRC: &str = r#"
#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    sqlite3 *db = NULL;
    assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
    assert(sqlite3_exec(db, "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);", NULL, NULL, NULL) == SQLITE_OK);

    xcloom_sqlite_trace_ctx ctx;
    assert(xcloom_sqlite_trace_init(&ctx, 15000) == 0);
    assert(xcloom_sqlite_trace_attach(db, &ctx) == SQLITE_OK);

    assert(sqlite3_exec(db, "INSERT INTO notes (id, body) VALUES (42, 'traced-row');", NULL, NULL, NULL) == SQLITE_OK);

    sqlite3_stmt *stmt = NULL;
    assert(sqlite3_prepare_v2(db, "SELECT body FROM notes WHERE id = ?1", -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_bind_int64(stmt, 1, 42) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);
    sqlite3_finalize(stmt);

    int saw_notes_table = 0;
    for (size_t i = 0; i < ctx.touched_table_count; ++i) {
        if (strcmp(ctx.touched_tables[i], "notes") == 0) {
            saw_notes_table = 1;
        }
    }
    assert(saw_notes_table == 1);
    assert(ctx.row_count >= 1);
    assert(ctx.rows[0].rowid == 42);
    assert(ctx.query_count >= 1);

    int saw_expanded_select = 0;
    for (size_t i = 0; i < ctx.query_count; ++i) {
        size_t idx = (ctx.query_head + i) % XCLOOM_SQLITE_MAX_QUERY_EVENTS;
        if (ctx.queries[idx].expanded_sql != NULL &&
            strstr(ctx.queries[idx].expanded_sql, "WHERE id = 42") != NULL) {
            saw_expanded_select = 1;
        }
    }
    assert(saw_expanded_select == 1);

    xcloom_sqlite_trace_detach(db);
    xcloom_sqlite_trace_destroy(&ctx);
    sqlite3_close(db);
    printf("trace_ok\n");
    return 0;
}
"#;

static DARWIN_FIXTURES: OnceLock<CompiledDarwinFixtures> = OnceLock::new();

fn require_darwin_oracle_tools() {
    assert!(
        Path::new("/usr/bin/sqlite3").is_file(),
        "required oracle tool /usr/bin/sqlite3 is missing"
    );
    let sqlite_ver = Command::new("/usr/bin/sqlite3")
        .arg("--version")
        .output()
        .expect("execute /usr/bin/sqlite3 --version");
    assert!(
        sqlite_ver.status.success(),
        "/usr/bin/sqlite3 --version failed: {}",
        String::from_utf8_lossy(&sqlite_ver.stderr)
    );

    let clang_ver = Command::new("clang")
        .arg("--version")
        .output()
        .expect("execute clang --version");
    assert!(
        clang_ver.status.success(),
        "required oracle tool clang failed: {}",
        String::from_utf8_lossy(&clang_ver.stderr)
    );

    let swiftc_find = Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
        .expect("execute xcrun --find swiftc");
    assert!(
        swiftc_find.status.success(),
        "required oracle tool `xcrun swiftc` is missing: {}",
        String::from_utf8_lossy(&swiftc_find.stderr)
    );
}

fn compiled_fixtures() -> &'static CompiledDarwinFixtures {
    DARWIN_FIXTURES.get_or_init(|| {
        require_darwin_oracle_tools();

        let dir = tempfile::tempdir().expect("create OnceLock fixture tempdir");

        // 1. Compile libXCLoomReproShim.dylib via clang -dynamiclib.
        let shim_dylib = dir.path().join("libXCLoomReproShim.dylib");
        compile_repro_shim_dylib(&shim_dylib).expect("compile libXCLoomReproShim.dylib");
        assert!(shim_dylib.is_file());

        // 2. Compile and link XCLOOM_SQLITE_TRACE_C with a live C SQLite driver under -Werror.
        let trace_c = dir.path().join("xcloom_sqlite_trace_driver.c");
        let trace_bin = dir.path().join("xcloom_sqlite_trace_driver");
        let combined_trace_c = format!("{XCLOOM_SQLITE_TRACE_C}\n{C_SQLITE_TRACE_DRIVER_SRC}\n");
        fs::write(&trace_c, combined_trace_c).expect("write xcloom_sqlite_trace_driver.c");
        let trace_out = Command::new("clang")
            .args(["-O2", "-Wall", "-Wextra", "-Werror", "-lsqlite3", "-o"])
            .arg(&trace_bin)
            .arg(&trace_c)
            .output()
            .expect("compile XCLOOM_SQLITE_TRACE_C driver with clang");
        assert!(
            trace_out.status.success(),
            "XCLOOM_SQLITE_TRACE_C failed to compile: {}",
            String::from_utf8_lossy(&trace_out.stderr)
        );

        // 3. Compile real Swift client executable via xcrun swiftc.
        let swift_src = dir.path().join("repro_client.swift");
        let swift_bin = dir.path().join("repro_client");
        fs::write(&swift_src, SWIFT_REPRO_CLIENT_SRC).expect("write repro_client.swift");
        let swift_out = Command::new("xcrun")
            .args(["swiftc", "-Onone", "-lsqlite3", "-o"])
            .arg(&swift_bin)
            .arg(&swift_src)
            .output()
            .expect("compile Swift client with xcrun swiftc");
        assert!(
            swift_out.status.success(),
            "xcrun swiftc failed compiling repro client: {}",
            String::from_utf8_lossy(&swift_out.stderr)
        );
        assert!(swift_bin.is_file());

        CompiledDarwinFixtures {
            _dir: dir,
            shim_dylib,
            swift_client_bin: swift_bin,
            sqlite_trace_bin: trace_bin,
        }
    })
}

#[derive(Debug, Deserialize)]
struct QueriedNoteRow {
    id: i64,
    title: String,
    body: String,
}

#[derive(Debug, Deserialize)]
struct SwiftClientReport {
    gettimeofday_sec: i64,
    gettimeofday_date: String,
    gettimeofday_iso: String,
    clock_gettime_sec: i64,
    clock_gettime_date: String,
    clock_gettime_iso: String,
    shadow_token: String,
    sqlite_count: i64,
    sqlite_rows: Vec<QueriedNoteRow>,
    profile_status: u16,
    profile_body: String,
    sse_status: u16,
    sse_content_type: String,
    sse_body: String,
    miss_status: u16,
    miss_header: String,
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn darwin_repro_e2e_oracle_sqlite_slice_capsule_clonefile_clock_and_sse() {
    let fixtures = compiled_fixtures();

    // Run live C SQLite authorizer/trace driver compiled from XCLOOM_SQLITE_TRACE_C.
    let trace_run = Command::new(&fixtures.sqlite_trace_bin)
        .output()
        .expect("execute C SQLite trace driver");
    assert!(
        trace_run.status.success(),
        "C SQLite trace driver failed: {}",
        String::from_utf8_lossy(&trace_run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&trace_run.stdout).trim(),
        "trace_ok"
    );

    let work = tempfile::tempdir().expect("create oracle tempdir");
    let source_db = work.path().join("multi_mb_history.sqlite");
    let sliced_db = work.path().join("sliced_notes.sqlite");

    // Step 1: Create a real multi-MB SQLite database with 20,000 private historical rows
    // (`secret_note_0..19999`) plus 3 touched rows at rowid 7, 42, 99, an index, and a
    // trigger referencing an excluded table.
    {
        let conn = Connection::open(&source_db).expect("create source sqlite db");
        conn.execute_batch(
            "PRAGMA synchronous = OFF;
             PRAGMA journal_mode = MEMORY;
             CREATE TABLE excluded_audit (id INTEGER PRIMARY KEY, entry TEXT);
             CREATE TABLE notes (
                 id INTEGER PRIMARY KEY,
                 title TEXT NOT NULL,
                 body TEXT NOT NULL
             );
             CREATE INDEX idx_notes_title ON notes(title);
             CREATE TRIGGER trg_notes_audit AFTER INSERT ON notes
             BEGIN
                 INSERT INTO excluded_audit(entry) VALUES (NEW.title);
             END;",
        )
        .expect("init schema");

        let tx = conn.unchecked_transaction().expect("begin bulk insert");
        {
            let mut stmt = tx
                .prepare("INSERT INTO notes (id, title, body) VALUES (?1, ?2, ?3)")
                .expect("prepare insert");
            let pad = "P".repeat(220);
            let mut secret_idx = 0usize;
            for rowid in 1..=20_003i64 {
                if matches!(rowid, 7 | 42 | 99) {
                    stmt.execute(rusqlite::params![
                        rowid,
                        format!("touched_note_{rowid}"),
                        format!("window_payload_for_rowid_{rowid}")
                    ])
                    .expect("insert touched row");
                } else {
                    stmt.execute(rusqlite::params![
                        rowid,
                        format!("secret_note_{secret_idx}"),
                        format!("private_history_{secret_idx}_{pad}")
                    ])
                    .expect("insert private row");
                    secret_idx += 1;
                }
            }
            assert_eq!(secret_idx, 20_000);
        }
        tx.commit().expect("commit 20,003 rows");
        conn.execute_batch("PRAGMA journal_mode = DELETE;")
            .expect("flush journal");
    }

    let source_size = fs::metadata(&source_db).expect("stat source db").len();
    assert!(
        source_size > 4 * 1024 * 1024,
        "expected multi-MB source SQLite database, got {} bytes",
        source_size
    );

    let mut read_set = SqliteReadSet::new();
    read_set.record_rowids("notes", [7, 42, 99]);

    let slice_report =
        slice_sqlite_database(&source_db, &sliced_db, &read_set).expect("slice sqlite database");
    assert_eq!(slice_report.integrity_check, "ok");
    assert_eq!(slice_report.total_rows_copied, 3);
    assert!(
        slice_report.output_bytes < 64 * 1024,
        "sliced SQLite DB must be < 64 KiB, got {} bytes",
        slice_report.output_bytes
    );

    // Oracle check via system /usr/bin/sqlite3.
    let integrity_out = Command::new("/usr/bin/sqlite3")
        .arg(&sliced_db)
        .arg("PRAGMA integrity_check;")
        .output()
        .expect("run /usr/bin/sqlite3 PRAGMA integrity_check");
    assert!(integrity_out.status.success());
    assert_eq!(String::from_utf8_lossy(&integrity_out.stdout).trim(), "ok");

    let count_out = Command::new("/usr/bin/sqlite3")
        .arg(&sliced_db)
        .arg("SELECT COUNT(*) FROM notes;")
        .output()
        .expect("run /usr/bin/sqlite3 SELECT COUNT(*)");
    assert!(count_out.status.success());
    assert_eq!(String::from_utf8_lossy(&count_out.stdout).trim(), "3");

    let slice_bytes = fs::read(&sliced_db).expect("read sliced sqlite bytes");
    assert!(
        !contains_bytes(&slice_bytes, b"secret_note_"),
        "raw sliced SQLite bytes leaked an untouched private note"
    );
    assert!(
        !contains_bytes(&slice_bytes, b"private_history_"),
        "raw sliced SQLite bytes leaked untouched private history"
    );

    // Step 2: Pack and seal full XCLR capsule with anchor_unix_ms = 2026-12-31T23:59:58Z.
    const ANCHOR_2026_NYE_MS: i64 = 1_798_761_598_000;
    let raw_jwt = "super-secret-live-jwt";
    let raw_defaults_token = "super-secret-defaults-access-token";
    let raw_sse_secret = "super-secret-sse-internal-key";

    let keychain_shadow = KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
        service: "com.xcloom.oracle".to_string(),
        account: "founder-account".to_string(),
        access_group: Some("TEAM.com.xcloom.shared".to_string()),
        secret_bytes: raw_jwt.as_bytes().to_vec(),
    }]);
    let expected_shadow_token = keychain_shadow
        .lookup(
            "com.xcloom.oracle",
            "founder-account",
            Some("TEAM.com.xcloom.shared"),
        )
        .expect("lookup expected shadow token")
        .to_string();
    assert!(expected_shadow_token.starts_with(KEYCHAIN_SHADOW_PREFIX));

    let mut ring = BreadcrumbRingBuffer::default();
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: ANCHOR_2026_NYE_MS - 20_000,
        kind: "tap".to_string(),
        target: "ExpiredBefore15s".to_string(),
        metadata: BTreeMap::new(),
    });
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: ANCHOR_2026_NYE_MS - 3_000,
        kind: "navigation".to_string(),
        target: "NotesDetailView".to_string(),
        metadata: BTreeMap::new(),
    });
    ring.push(UiBreadcrumb {
        timestamp_unix_ms: ANCHOR_2026_NYE_MS,
        kind: "shake".to_string(),
        target: "TriggerReproCapture".to_string(),
        metadata: BTreeMap::new(),
    });

    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: ANCHOR_2026_NYE_MS,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US.UTF-8".to_string(),
        },
        keychain_shadow,
        user_defaults_json: serde_json::json!({
            "active_note_id": 42,
            "access_token": raw_defaults_token
        }),
        sqlite_slices: BTreeMap::from([("notes.sqlite".to_string(), slice_bytes)]),
        network_exchanges: vec![
            NetworkExchange {
                method: "GET".to_string(),
                path_and_query: "/v1/profile".to_string(),
                request_headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    format!("Bearer {raw_jwt}"),
                )]),
                request_body: None,
                status: 200,
                response_headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
                body: ExchangeBody::Bytes {
                    data: br#"{"user":"alice","plan":"pro"}"#.to_vec(),
                },
                recorded_at_unix_ms: ANCHOR_2026_NYE_MS - 2_000,
            },
            NetworkExchange {
                method: "GET".to_string(),
                path_and_query: "/v1/events/stream".to_string(),
                request_headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    format!("Bearer {raw_jwt}"),
                )]),
                request_body: None,
                status: 200,
                response_headers: BTreeMap::new(),
                body: ExchangeBody::Sse {
                    frames: vec![
                        SseFrame {
                            event: Some("chunk".to_string()),
                            id: Some("1".to_string()),
                            data: serde_json::json!({
                                "seq": 1,
                                "text": "hello",
                                "secret": raw_sse_secret
                            })
                            .to_string(),
                            delay_ms: 0,
                        },
                        SseFrame {
                            event: Some("chunk".to_string()),
                            id: Some("2".to_string()),
                            data: serde_json::json!({"seq": 2, "text": "world"}).to_string(),
                            delay_ms: 0,
                        },
                        SseFrame {
                            event: Some("done".to_string()),
                            id: Some("3".to_string()),
                            data: serde_json::json!({"seq": 3, "complete": true}).to_string(),
                            delay_ms: 0,
                        },
                    ],
                },
                recorded_at_unix_ms: ANCHOR_2026_NYE_MS - 1_000,
            },
        ],
        ui_breadcrumbs: ring.snapshot_at(ANCHOR_2026_NYE_MS),
    };

    assert_eq!(payload.ui_breadcrumbs.len(), 2);

    let org_key = [0xA5u8; 32];
    let plaintext = serialize_scrubbed_plaintext(&payload).expect("serialize scrubbed plaintext");
    let sealed = seal_capsule(&payload, &org_key).expect("seal XCLR capsule");

    assert!(
        sealed.len() < 200 * 1024,
        "sealed XCLR capsule must stay under 200 KiB for 5G upload, got {} bytes",
        sealed.len()
    );
    for secret in [raw_jwt, raw_defaults_token, raw_sse_secret, "secret_note_"] {
        assert!(
            !contains_bytes(&plaintext, secret.as_bytes()),
            "raw secret `{secret}` leaked into serialized capsule plaintext"
        );
        assert!(
            !contains_bytes(&sealed, secret.as_bytes()),
            "raw secret `{secret}` leaked into sealed XCLR capsule bytes"
        );
    }

    let unsealed = unseal_capsule(&sealed, &org_key).expect("unseal XCLR capsule");

    // Materialize into an APFS clonefile(2)-hydrated sandbox.
    let base_container = work.path().join("base_app_container");
    fs::create_dir_all(base_container.join("sqlite")).expect("create base container");
    fs::write(
        base_container.join("bundle_marker.txt"),
        b"app-container-v1",
    )
    .expect("write container marker");
    fs::write(
        base_container.join("sqlite").join("notes.sqlite-wal"),
        b"stale-wal-must-be-cleared",
    )
    .expect("write stale wal");

    let sandbox_dir = work.path().join("hydrated_sandbox");
    let sandbox = materialize_repro_sandbox(&unsealed, Some(&base_container), &sandbox_dir)
        .expect("materialize repro sandbox");
    assert!(
        sandbox.used_apfs_clonefile,
        "expected APFS clonefile(2) on macOS sandbox hydration"
    );
    assert_eq!(
        fs::read(sandbox_dir.join("bundle_marker.txt")).expect("read cloned marker"),
        b"app-container-v1"
    );
    assert!(!sandbox_dir.join("sqlite").join("notes.sqlite-wal").exists());

    // Start local ReplayServer.
    let server = ReplayServer::start(unsealed.network_exchanges.clone())
        .await
        .expect("start ReplayServer");

    // Step 3: Launch real Swift executable with DYLD_INSERT_LIBRARIES=libXCLoomReproShim.dylib
    // and XCLOOM_VIRTUAL_EPOCH_MS=1798761598000 (async so ReplayServer stays responsive).
    let mut cmd = tokio::process::Command::new(&fixtures.swift_client_bin);
    for (k, v) in sandbox.child_env(Some(&fixtures.shim_dylib), Some(&server.base_url())) {
        cmd.env(k, v);
    }
    let output = cmd.output().await.expect("execute Swift repro client");
    assert!(
        output.status.success(),
        "Swift repro client failed (status={}): stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let report: SwiftClientReport =
        serde_json::from_slice(&output.stdout).expect("parse Swift client JSON report");

    // Verify interposed virtual clock observes 2026-12-31 (NOT real system wall-clock time).
    assert_eq!(
        report.gettimeofday_date, "2026-12-31",
        "gettimeofday did not observe virtual clock date: {}",
        report.gettimeofday_iso
    );
    assert_eq!(
        report.clock_gettime_date, "2026-12-31",
        "clock_gettime(CLOCK_REALTIME) did not observe virtual clock date: {}",
        report.clock_gettime_iso
    );
    assert!(
        (1_798_761_598..=1_798_761_630).contains(&report.gettimeofday_sec),
        "unexpected gettimeofday_sec: {}",
        report.gettimeofday_sec
    );
    assert!(
        (1_798_761_598..=1_798_761_630).contains(&report.clock_gettime_sec),
        "unexpected clock_gettime_sec: {}",
        report.clock_gettime_sec
    );

    // Verify Keychain shadow placeholder token lookup.
    assert_eq!(report.shadow_token, expected_shadow_token);
    assert!(!report.shadow_token.contains(raw_jwt));

    // Verify sliced SQLite rows observed by child process.
    assert_eq!(report.sqlite_count, 3);
    let ids: Vec<i64> = report.sqlite_rows.iter().map(|r| r.id).collect();
    assert_eq!(ids, vec![7, 42, 99]);
    assert_eq!(report.sqlite_rows[0].title, "touched_note_7");
    assert_eq!(report.sqlite_rows[1].title, "touched_note_42");
    assert_eq!(report.sqlite_rows[2].title, "touched_note_99");
    assert_eq!(report.sqlite_rows[1].body, "window_payload_for_rowid_42");

    // Verify ReplayServer HTTP + 3-event SSE stream + 504 miss using ONLY the shadow placeholder.
    assert_eq!(report.profile_status, 200);
    let profile_json: serde_json::Value =
        serde_json::from_str(&report.profile_body).expect("parse profile JSON response");
    assert_eq!(
        profile_json,
        serde_json::json!({"user": "alice", "plan": "pro"})
    );

    assert_eq!(report.sse_status, 200);
    assert!(report.sse_content_type.starts_with("text/event-stream"));
    assert!(report.sse_body.contains("event: chunk\nid: 1\n"));
    assert!(report.sse_body.contains("\"text\":\"hello\""));
    assert!(report.sse_body.contains("XCLOOM_REDACTED_"));
    assert!(!report.sse_body.contains(raw_sse_secret));
    assert!(report
        .sse_body
        .contains("event: chunk\nid: 2\ndata: {\"seq\":2,\"text\":\"world\"}\n\n"));
    assert!(report
        .sse_body
        .contains("event: done\nid: 3\ndata: {\"complete\":true,\"seq\":3}\n\n"));

    assert_eq!(report.miss_status, 504);
    assert_eq!(report.miss_header, "1");

    // Confirm ReplayServer received ONLY the Keychain shadow placeholder and never the raw JWT.
    let observed = server.observed_requests();
    assert_eq!(observed.len(), 3);
    let expected_auth = format!("Bearer {expected_shadow_token}");
    for req in &observed {
        assert_eq!(req.authorization.as_deref(), Some(expected_auth.as_str()));
        assert!(!req.authorization.as_deref().unwrap_or("").contains(raw_jwt));
    }

    // Second run with a year-2000 virtual epoch proves multi-decade clock shifting in both directions.
    let mut past_cmd = tokio::process::Command::new(&fixtures.swift_client_bin);
    for (k, v) in sandbox.child_env(Some(&fixtures.shim_dylib), Some(&server.base_url())) {
        past_cmd.env(k, v);
    }
    past_cmd.env("XCLOOM_VIRTUAL_EPOCH_MS", "946684800000"); // 2000-01-01T00:00:00Z
    let past_out = past_cmd
        .output()
        .await
        .expect("execute Swift repro client for Y2K epoch");
    assert!(
        past_out.status.success(),
        "Y2K Swift client run failed: {}",
        String::from_utf8_lossy(&past_out.stderr)
    );
    let past_report: SwiftClientReport =
        serde_json::from_slice(&past_out.stdout).expect("parse Y2K report");
    assert_eq!(past_report.gettimeofday_date, "2000-01-01");
    assert_eq!(past_report.clock_gettime_date, "2000-01-01");

    let _ = REPRO_MISS_HEADER;
    server.shutdown().await;
}

#[test]
fn darwin_sqlite_default_vfs_xread_page_tracer_preserves_authorizer_across_connections() {
    require_darwin_oracle_tools();
    let td = tempfile::tempdir().expect("create vfs trace tempdir");
    let db_path = td.path().join("vfs_traced.sqlite");

    // 1. Build a real multi-page on-disk SQLite DB with deterministic 4096-byte pages.
    {
        let conn = Connection::open(&db_path).expect("create multi-page sqlite db");
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA journal_mode = DELETE;
             CREATE TABLE articles (
                 id INTEGER PRIMARY KEY,
                 slug TEXT NOT NULL,
                 body TEXT NOT NULL
             );
             CREATE INDEX idx_articles_slug ON articles(slug);",
        )
        .expect("init schema");
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut stmt = tx
                .prepare("INSERT INTO articles (id, slug, body) VALUES (?1, ?2, ?3)")
                .unwrap();
            let filler = "B".repeat(420);
            for id in 1..=260i64 {
                stmt.execute(rusqlite::params![
                    id,
                    format!("slug-{id:04}"),
                    format!("article-body-{id:04}-{filler}")
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }

    let db_bytes = fs::metadata(&db_path).unwrap().len();
    let total_pages = (db_bytes / 4096) as u32;
    assert!(
        total_pages >= 20,
        "expected >= 20 SQLite pages on disk, got {total_pages} ({db_bytes} bytes)"
    );

    // 2. Compile sqlite_vfs_trace.c against system -lsqlite3 under -Wall -Wextra -Werror
    //    and verify passive xRead page capture across 2 connections while a custom
    //    sqlite3_set_authorizer + sqlite3_trace_v2 on connection 1 remain 100% intact!
    let driver_c = td.path().join("vfs_driver.c");
    let driver_bin = td.path().join("vfs_driver");
    let c_src = format!(
        r#"{XCLOOM_SQLITE_TRACE_C}

#include <stdio.h>

static int g_custom_auth_calls = 0;
static int g_custom_trace_calls = 0;

static int app_custom_authorizer(
    void *ctx,
    int action,
    const char *a1,
    const char *a2,
    const char *db_name,
    const char *trigger_name
) {{
    (void)ctx; (void)action; (void)a1; (void)a2; (void)db_name; (void)trigger_name;
    g_custom_auth_calls += 1;
    return SQLITE_OK;
}}

static int app_custom_trace(unsigned mask, void *ctx, void *p, void *x) {{
    (void)mask; (void)ctx; (void)p; (void)x;
    g_custom_trace_calls += 1;
    return 0;
}}

int main(int argc, char **argv) {{
    if (argc != 2) return 2;
    const char *db_path = argv[1];

    if (xcloom_sqlite_vfs_register(1) != SQLITE_OK) return 3;

    sqlite3 *db1 = NULL;
    sqlite3 *db2 = NULL;
    if (sqlite3_open_v2(db_path, &db1, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) return 4;
    if (sqlite3_open_v2(db_path, &db2, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) return 5;

    /* Force classic xRead (disable mmap) on db1 and keep default on db2 so both paths are exercised */
    (void)sqlite3_exec(db1, "PRAGMA mmap_size = 0; PRAGMA cache_size = 8;", NULL, NULL, NULL);
    (void)sqlite3_exec(db2, "PRAGMA mmap_size = 0; PRAGMA cache_size = 8;", NULL, NULL, NULL);

    /* Install GRDB/CoreData-style single-slot hooks on db1 */
    if (sqlite3_set_authorizer(db1, app_custom_authorizer, NULL) != SQLITE_OK) return 6;
    if (sqlite3_trace_v2(db1, SQLITE_TRACE_STMT, app_custom_trace, NULL) != SQLITE_OK) return 7;

    g_custom_auth_calls = 0;
    g_custom_trace_calls = 0;
    xcloom_sqlite_vfs_reset();

    sqlite3_stmt *s1 = NULL;
    if (sqlite3_prepare_v2(db1, "SELECT body FROM articles WHERE id = 3;", -1, &s1, NULL) != SQLITE_OK) return 8;
    if (sqlite3_step(s1) != SQLITE_ROW) return 9;
    sqlite3_finalize(s1);

    sqlite3_stmt *s2 = NULL;
    if (sqlite3_prepare_v2(db2, "SELECT body FROM articles WHERE id = 255;", -1, &s2, NULL) != SQLITE_OK) return 10;
    if (sqlite3_step(s2) != SQLITE_ROW) return 11;
    sqlite3_finalize(s2);

    uint32_t pages[512];
    size_t count = xcloom_sqlite_vfs_snapshot_pages("vfs_traced.sqlite", pages, 512);
    size_t other_count = xcloom_sqlite_vfs_snapshot_pages("unrelated.sqlite", NULL, 0);

    sqlite3_close(db1);
    sqlite3_close(db2);
    (void)xcloom_sqlite_vfs_unregister();

    printf("{{\"page_count\":%zu,\"other_count\":%zu,\"auth_calls\":%d,\"trace_calls\":%d,\"pages\":[",
           count, other_count, g_custom_auth_calls, g_custom_trace_calls);
    for (size_t i = 0; i < count; ++i) {{
        printf("%s%u", (i == 0 ? "" : ","), pages[i]);
    }}
    printf("]}}\n");
    return 0;
}}
"#
    );
    fs::write(&driver_c, c_src).unwrap();

    let compile = Command::new("clang")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-lsqlite3",
            "-o",
        ])
        .arg(&driver_bin)
        .arg(&driver_c)
        .output()
        .expect("compile vfs_driver.c");
    assert!(
        compile.status.success(),
        "vfs_driver.c failed to compile:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&driver_bin)
        .arg(&db_path)
        .output()
        .expect("run vfs_driver");
    assert!(
        run.status.success(),
        "vfs_driver exited with {:?}: stderr={}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );

    let doc: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let page_count = doc["page_count"].as_u64().unwrap() as usize;
    let other_count = doc["other_count"].as_u64().unwrap();
    let auth_calls = doc["auth_calls"].as_i64().unwrap();
    let trace_calls = doc["trace_calls"].as_i64().unwrap();
    let pages: Vec<u32> = doc["pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();

    assert_eq!(other_count, 0);
    assert!(
        auth_calls >= 1,
        "custom sqlite3_set_authorizer must remain untouched and fire during SELECT"
    );
    assert!(
        trace_calls >= 1,
        "custom sqlite3_trace_v2 must remain untouched and fire during SELECT"
    );
    assert!(
        page_count >= 2 && (page_count as u32) < total_pages,
        "point SELECTs across 2 connections must record touched B-tree pages ({page_count}) without reading all {total_pages} pages: {pages:?}"
    );
    for (idx, &p) in pages.iter().enumerate() {
        assert!(
            (1..=total_pages).contains(&p),
            "recorded 1-based page {p} out of range 1..={total_pages}"
        );
        if idx > 0 {
            assert!(
                pages[idx - 1] < p,
                "snapshot pages must be strictly sorted & deduplicated: {pages:?}"
            );
        }
    }
}

#[tokio::test]
async fn darwin_repro_shim_ios_simulator_slice_secitem_interpose_and_urlprotocol_redirect() {
    let fixtures = compiled_fixtures();
    let td = tempfile::tempdir().unwrap();

    // 1. Verify compile_repro_shim_dylib_for_platform("ios-simulator") emits LC_BUILD_VERSION platform == 7.
    let sim_shim = td.path().join("libXCLoomReproShim_sim.dylib");
    xcloom_repro::compile_repro_shim_dylib_for_platform(&sim_shim, "ios-simulator")
        .expect("compile repro shim for ios-simulator");
    let sim_bytes = fs::read(&sim_shim).unwrap();
    let ncmds = u32::from_le_bytes(sim_bytes[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut found_platform = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(sim_bytes[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(sim_bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x32 {
            found_platform = Some(u32::from_le_bytes(
                sim_bytes[off + 8..off + 12].try_into().unwrap(),
            ));
            break;
        }
        off += cmdsize;
    }
    assert_eq!(
        found_platform,
        Some(7),
        "ios-simulator repro shim must carry LC_BUILD_VERSION platform == 7"
    );

    // 2. Materialize sandbox + ReplayServer and verify simctl_child_env / launch_args + live
    //    SecItemCopyMatching interpose + NSURLProtocol external URL redirect!
    let keychain_shadow = KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
        service: "com.xcloom.sim.oracle".to_string(),
        account: "sim-user".to_string(),
        access_group: None,
        secret_bytes: b"top-secret-sim-token".to_vec(),
    }]);
    let expected_shadow = keychain_shadow
        .lookup("com.xcloom.sim.oracle", "sim-user", None)
        .unwrap()
        .to_string();

    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "America/Los_Angeles".to_string(),
            locale_id: "ja_JP.UTF-8".to_string(),
        },
        keychain_shadow,
        user_defaults_json: serde_json::json!({"onboarding_done": true}),
        sqlite_slices: BTreeMap::new(),
        network_exchanges: vec![NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/remote-config?env=prod".to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: br#"{"feature_flag":true}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_798_761_597_000,
        }],
        ui_breadcrumbs: vec![],
    };
    let sandbox_dir = td.path().join("sim_sandbox");
    let sandbox = materialize_repro_sandbox(&payload, None, &sandbox_dir).unwrap();
    let server = ReplayServer::start(payload.network_exchanges.clone())
        .await
        .unwrap();

    let sim_env: BTreeMap<String, String> = sandbox
        .simctl_child_env(Some(&sim_shim), Some(&server.base_url()))
        .into_iter()
        .collect();
    assert_eq!(
        sim_env
            .get("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES")
            .map(String::as_str),
        Some(sim_shim.to_str().unwrap())
    );
    assert_eq!(
        sim_env
            .get("SIMCTL_CHILD_XCLOOM_REPRO_BASE_URL")
            .map(String::as_str),
        Some(server.base_url().as_str())
    );
    let args = sandbox.launch_args();
    assert_eq!(
        args,
        vec![
            "-AppleLocale".to_string(),
            "ja_JP".to_string(),
            "-AppleLanguages".to_string(),
            "(ja-JP)".to_string(),
        ]
    );

    // 3. Compile & launch Swift binary calling real Security.SecItemCopyMatching AND
    //    URLSession against https://api.production.invalid/v1/remote-config?env=prod!
    let swift_src = td.path().join("sec_and_url_client.swift");
    let swift_bin = td.path().join("sec_and_url_client");
    fs::write(
        &swift_src,
        r#"import Foundation
import Security

// A. Call Security's SecItemCopyMatching directly — interposed by libXCLoomReproShim.dylib!
let hitQuery: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "com.xcloom.sim.oracle",
    kSecAttrAccount as String: "sim-user",
    kSecReturnData as String: true
]
var hitOut: CFTypeRef?
let hitStatus = SecItemCopyMatching(hitQuery as CFDictionary, &hitOut)
let hitString = (hitOut as? Data).flatMap { String(data: $0, encoding: .utf8) } ?? ""

let missQuery: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "com.xcloom.sim.oracle",
    kSecAttrAccount as String: "nonexistent-account",
    kSecReturnData as String: true
]
var missOut: CFTypeRef?
let missStatus = SecItemCopyMatching(missQuery as CFDictionary, &missOut)

// B. Call URLSession against external https://api.production.invalid — redirected to ReplayServer!
let session = URLSession(configuration: .ephemeral)
let sem = DispatchSemaphore(value: 0)
var httpCode = -1
var httpBody = ""
let url = URL(string: "https://api.production.invalid/v1/remote-config?env=prod")!
let task = session.dataTask(with: url) { data, resp, _ in
    if let http = resp as? HTTPURLResponse {
        httpCode = http.statusCode
    }
    if let data = data {
        httpBody = String(data: data, encoding: .utf8) ?? ""
    }
    sem.signal()
}
task.resume()
sem.wait()
session.invalidateAndCancel()

let report: [String: Any] = [
    "hit_status": hitStatus,
    "hit_token": hitString,
    "miss_status": missStatus,
    "http_code": httpCode,
    "http_body": httpBody
]
let out = try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
FileHandle.standardOutput.write(out)
"#,
    )
    .unwrap();

    let swift_compile = Command::new("xcrun")
        .args(["swiftc", "-Onone", "-framework", "Security", "-o"])
        .arg(&swift_bin)
        .arg(&swift_src)
        .output()
        .unwrap();
    assert!(
        swift_compile.status.success(),
        "sec_and_url_client.swift failed to compile:\n{}",
        String::from_utf8_lossy(&swift_compile.stderr)
    );

    let mut cmd = tokio::process::Command::new(&swift_bin);
    for (k, v) in sandbox.child_env(Some(&fixtures.shim_dylib), Some(&server.base_url())) {
        cmd.env(k, v);
    }
    cmd.env("XCLOOM_API_REWRITE_HOSTS", "api.production.invalid");
    let out = cmd.output().await.unwrap();
    assert!(
        out.status.success(),
        "sec_and_url_client failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["hit_status"], 0, "expected errSecSuccess (0): {doc}");
    assert_eq!(doc["hit_token"], expected_shadow);
    assert_eq!(
        doc["miss_status"], -25300,
        "expected errSecItemNotFound (-25300) without touching host Keychain: {doc}"
    );
    assert_eq!(doc["http_code"], 200);
    assert_eq!(doc["http_body"], r#"{"feature_flag":true}"#);

    server.shutdown().await;
}

/// `02-P0-3` live ABI parity proof: compile a real macOS Swift `.dylib` containing the exact
/// `dlsym("xcloom_repro_scrub_json_utf8")` + `dlsym("xcloom_repro_free_buf")` invocation from
/// `crates/xcloom-sim/runtime/hot_agent_edge_handle.swift`, `dlopen` it into this Rust process
/// where the actual `xcloom_repro::ffi` `extern "C"` symbols live, and execute the Swift -> Rust
/// C FFI roundtrip across both non-empty and empty inputs with zero memory corruption.
#[test]
fn swift_dlsym_calls_real_rust_repro_scrubber_ffi_abi_without_corruption() {
    use std::ffi::{c_char, c_void, CString};

    // Pin both C ABI symbols into this process's symbol table so `dlsym(RTLD_DEFAULT, ...)` finds them.
    let scrub_addr = xcloom_repro::xcloom_repro_scrub_json_utf8 as *const c_void;
    let free_addr = xcloom_repro::xcloom_repro_free_buf as *const c_void;
    assert!(!scrub_addr.is_null() && !free_addr.is_null());

    // Extract the exact `scrubJsonBytes` FFI block from `hot_agent_edge_handle.swift` so this test
    // fails if the production Swift code ever drifts from the Rust 3-arg / 1-arg C ABI.
    let handle_swift = include_str!("../../xcloom-sim/runtime/hot_agent_edge_handle.swift");
    let fn_start = handle_swift
        .find("if let scrubSym = dlsym(rtldDefault, \"xcloom_repro_scrub_json_utf8\")")
        .expect("hot_agent_edge_handle.swift must look up xcloom_repro_scrub_json_utf8");
    let block_end = handle_swift[fn_start..]
        .find("\n\n        var redactedCount = 0")
        .map(|off| fn_start + off)
        .expect("end of FFI block in scrubJsonBytes");
    let exact_ffi_block = &handle_swift[fn_start..block_end];

    let td = TempDir::new().unwrap();
    let swift_src = td.path().join("swift_ffi_probe.swift");
    let swift_dylib = td.path().join("libswift_ffi_probe.dylib");

    let harness = format!(
        r#"import Foundation
import Darwin

@_cdecl("xcloom_test_swift_invoke_repro_ffi")
public func xcloom_test_swift_invoke_repro_ffi(
    _ inPtr: UnsafePointer<UInt8>?,
    _ inLen: Int,
    _ outBuf: UnsafeMutablePointer<UInt8>?,
    _ outCap: Int,
    _ outWritten: UnsafeMutablePointer<Int>?
) -> Int32 {{
    let rawJson: Data
    if let p = inPtr, inLen > 0 {{
        rawJson = Data(bytes: p, count: inLen)
    }} else {{
        rawJson = Data()
    }}
    var workingData = rawJson
    let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
    guard dlsym(rtldDefault, "xcloom_repro_scrub_json_utf8") != nil,
          dlsym(rtldDefault, "xcloom_repro_free_buf") != nil else {{
        return -10
    }}
    {exact_ffi_block}
    if let w = outWritten {{
        w.pointee = workingData.count
    }}
    if workingData.count > outCap {{
        return -2
    }}
    if let dst = outBuf, !workingData.isEmpty {{
        workingData.copyBytes(to: dst, count: workingData.count)
    }}
    return 0
}}
"#
    );
    fs::write(&swift_src, harness).unwrap();

    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-swift-version",
            "6",
            "-emit-library",
            "-parse-as-library",
            "-Onone",
            "-o",
        ])
        .arg(&swift_dylib)
        .arg(&swift_src)
        .output()
        .expect("invoke xcrun swiftc");
    assert!(
        compile.status.success(),
        "swift_ffi_probe.swift failed to compile:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let dylib_c = CString::new(swift_dylib.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(dylib_c.as_ptr(), libc::RTLD_NOW) };
    assert!(!handle.is_null(), "dlopen libswift_ffi_probe.dylib failed");

    let sym_name = CString::new("xcloom_test_swift_invoke_repro_ffi").unwrap();
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlsym xcloom_test_swift_invoke_repro_ffi failed"
    );

    type ProbeFn = unsafe extern "C" fn(*const u8, usize, *mut u8, usize, *mut usize) -> i32;
    let probe: ProbeFn = unsafe { std::mem::transmute(sym) };

    // 1. Live JSON with secrets + numeric PIN -> Rust FFI scrubs both via Swift dlsym!
    let input = r#"{"user":"alice","access_token":"Bearer live-secret-token-42","pin":9876}"#;
    let mut out_buf = vec![0u8; 4096];
    let mut out_len = 0usize;
    let rc = unsafe {
        probe(
            input.as_ptr(),
            input.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut out_len,
        )
    };
    assert_eq!(
        rc, 0,
        "Swift dlsym -> Rust xcloom_repro_scrub_json_utf8 failed (rc={rc})"
    );
    let scrubbed = std::str::from_utf8(&out_buf[..out_len]).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(scrubbed).unwrap();
    assert_eq!(parsed["user"], "alice");
    assert!(
        !scrubbed.contains("live-secret-token-42"),
        "raw secret leaked: {scrubbed}"
    );
    assert!(
        parsed["access_token"]
            .as_str()
            .is_some_and(|s| s.contains(xcloom_repro::REDACTED_PREFIX)),
        "expected Rust REDACTED_PREFIX from FFI scrubber: {scrubbed}"
    );
    assert_ne!(
        parsed["pin"].as_i64(),
        Some(9876),
        "numeric PIN must be scrubbed by Rust FFI: {scrubbed}"
    );

    // 2. Empty input -> must return cleanly without crashing or leaking.
    let mut empty_len = 99usize;
    let rc_empty = unsafe {
        probe(
            std::ptr::null(),
            0,
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut empty_len,
        )
    };
    assert_eq!(rc_empty, 0);
    assert_eq!(empty_len, 0);

    // Silence unused import warning for c_char if not referenced directly.
    let _ = std::marker::PhantomData::<c_char>;
    unsafe { libc::dlclose(handle) };
}
