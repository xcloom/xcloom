//! Renderers against the JSON the server at `routes/cache.rs` and `routes/builds_query.rs`
//! serializes (`CacheStats`, `CacheListPage`, `CacheClearOutcome`, `LogMatch`, cache-why).

use super::*;
use serde_json::json;

fn stats_doc() -> Value {
    json!({
        "ok": true, "slot_id": "acme", "repo": null,
        "total_bytes": 3_221_225_472u64, "object_count": 1500, "quota_bytes": 10_737_418_240u64,
        "tracked_usage_bytes": 3_221_225_472u64,
        "direct_cas": { "bytes": 2_147_483_648u64, "object_count": 1400, "hit_count": 9200 },
        "spm": { "available": true, "unavailable_reason": null, "bytes": 1_073_741_824u64,
                 "object_count": 100, "hit_count": null, "hits_tracked": false, "listing_truncated": false },
        "repos": [
            { "repo_id": "acme/app", "direct_cas_bytes": 2_147_483_648u64, "direct_cas_objects": 1400,
              "spm_bytes": 0, "spm_objects": 0, "object_count": 1400, "hit_count": 9200,
              "last_hit_at": 1_795_900_000.0 },
            { "repo_id": "app-1", "direct_cas_bytes": 0, "direct_cas_objects": 0,
              "spm_bytes": 1_073_741_824u64, "spm_objects": 100, "object_count": 100, "hit_count": 0,
              "last_hit_at": null }
        ]
    })
}

#[test]
fn stats_show_kinds_quota_and_repos_with_untracked_spm_hits_as_dash() {
    let text = render_stats(&stats_doc());
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "Server cache: all repositories of acme");
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        ["KIND", "OBJECTS", "SIZE", "HITS"]
    );
    assert!(lines[2].starts_with("direct_cas  1400"), "{text}");
    assert!(
        lines[2].contains("2.0 GiB") && lines[2].contains("9200"),
        "{text}"
    );
    // SwiftPM hits are not tracked by the server: `-`, never `0`.
    let spm: Vec<&str> = lines[3]
        .split("  ")
        .filter(|c| !c.trim().is_empty())
        .map(str::trim)
        .collect();
    assert_eq!(
        spm,
        ["spm", "100", "1.0 GiB", "-", "hits not tracked"],
        "{text}"
    );
    assert_eq!(lines[4], "Total: 3.0 GiB of 10.0 GiB quota, 1500 objects");
    assert!(
        text.contains("acme/app  2.0 GiB     0 B      1400     9200  2026-11-28 21:06"),
        "{text}"
    );
    assert!(
        text.contains("app-1     0 B         1.0 GiB  100      0     -"),
        "{text}"
    );

    let mut one = stats_doc();
    one["repo"] = json!("acme/app");
    one["spm"]["available"] = json!(false);
    one["spm"]["unavailable_reason"] = json!("r2_not_configured");
    let text = render_stats(&one);
    assert!(text.starts_with("Server cache: acme/app\n"), "{text}");
    assert!(text.contains("unavailable (r2_not_configured)"), "{text}");
}

#[test]
fn list_reads_repo_bucket_hits_and_offers_the_next_page() {
    let doc = json!({
        "ok": true, "kind": null, "repo": "acme/app",
        "entries": [
            { "key": "k1", "kind": "direct_cas", "bucket": "swift", "repo_id": "acme/app",
              "size_bytes": 2048, "updated_at": 1_795_000_000.0, "hit_count": 7, "last_hit_at": 1_795_900_000.0 },
            { "key": "spm-v1/x", "kind": "spm", "bucket": null, "repo_id": "acme/app",
              "size_bytes": 1_048_576, "updated_at": null, "hit_count": null, "last_hit_at": null }
        ],
        "next_cursor": "c_abc"
    });
    let text = render_list(&doc);
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0]
            .starts_with("KIND        REPO      BUCKET  KEY       SIZE     HITS  LAST HIT (UTC)"),
        "{text}"
    );
    assert!(
        lines[1]
            .starts_with("direct_cas  acme/app  swift   k1        2.0 KiB  7     2026-11-28 21:06"),
        "{text}"
    );
    assert!(
        lines[2].starts_with("spm         acme/app  -       spm-v1/x  1.0 MiB  -     -"),
        "{text}"
    );
    assert!(
        text.ends_with("More entries: add `--cursor c_abc`"),
        "{text}"
    );
    let empty =
        json!({ "ok": true, "repo": null, "slot_id": "acme", "entries": [], "next_cursor": null });
    assert_eq!(
        render_list(&empty),
        "No cache entries for all repositories of acme."
    );
}

#[test]
fn clear_reports_pending_deletes_and_fails_when_partial() {
    let done = json!({
        "ok": true, "slot_id": "acme", "repo": "acme/app", "kind": "all",
        "cleared_count": 40, "reclaimed_bytes": 4096, "pending_deletes": 2, "remaining_count": 0, "partial": false,
        "direct_cas": { "cleared_count": 40, "reclaimed_bytes": 4096, "pending_deletes": 2, "remaining_count": 0, "error": null },
        "spm": null
    });
    let (text, failure) = clear_outcome(&done);
    assert_eq!(
        text,
        "Cleared all cache of acme/app: 40 entries, 4.0 KiB reclaimed\n  2 objects are unreachable and their storage delete is still running"
    );
    assert!(failure.is_none());

    let partial = json!({
        "ok": true, "slot_id": "acme", "repo": "acme/app", "kind": "all",
        "cleared_count": 10, "reclaimed_bytes": 1024, "pending_deletes": 0, "remaining_count": 30, "partial": true,
        "direct_cas": { "cleared_count": 10, "reclaimed_bytes": 1024, "pending_deletes": 0, "remaining_count": 30, "error": "r2_rate_limited" },
        "spm": { "cleared_count": 0, "reclaimed_bytes": 0, "pending_deletes": 0, "remaining_count": 0, "error": null }
    });
    let (text, failure) = clear_outcome(&partial);
    assert!(
        text.contains("  direct_cas: stopped early (r2_rate_limited), 30 entries left"),
        "{text}"
    );
    assert_eq!(
        failure.as_deref(),
        Some("cache clear stopped early (direct_cas: r2_rate_limited): 30 entries remain; run the command again")
    );
}

#[test]
fn cache_why_prints_attribution_or_fails_with_the_server_reason() {
    let doc = json!({
        "ok": true, "build_id": "vx_1", "status": "succeeded", "cache_hits": 312, "cache_misses": 48,
        "cas_replay": { "measured": true, "saved_ms": 18400, "saved_seconds": 18.4, "measured_tasks": 312, "source": "worker_measured" },
        "logs_purged": false, "zero_log_retention": false, "console_url": "https://console.example.com/builds/vx_1",
        "available": true,
        "cache_explain": {
            "hits": 312, "misses": 48, "hit_rate_pct": 86.7,
            "by_target": [{ "target": "CoreKit", "hits": 120, "misses": 34, "miss_ms": 18400 }],
            "top_causes": [{ "reason": "absolute_path_in_key", "tasks": 22, "miss_ms": 12100 }],
            "always_run_scripts": ["Run Script: SwiftLint"]
        }
    });
    let (text, failure) = why_outcome(&doc);
    assert!(failure.is_none());
    assert!(text.starts_with("Build vx_1 (succeeded): 312 cache hits, 48 misses\n  Replay saved 18.4s over 312 tasks (worker_measured)\n  Attribution: 312 hits, 48 misses (86.7% hit)"), "{text}");
    assert!(
        text.contains("absolute_path_in_key  22     12.1s"),
        "{text}"
    );
    assert!(text.contains("CoreKit  120   34      18.4s"), "{text}");
    assert!(
        text.contains("  Always-run scripts: Run Script: SwiftLint"),
        "{text}"
    );
    assert!(
        text.ends_with("  Console: https://console.example.com/builds/vx_1"),
        "{text}"
    );

    let none = json!({
        "ok": true, "build_id": "vx_2", "status": "succeeded", "cache_hits": null, "cache_misses": null,
        "cas_replay": { "measured": false }, "logs_purged": true, "zero_log_retention": true,
        "console_url": "https://c.example/builds/vx_2", "available": false, "reason": "logs_purged", "cache_explain": null
    });
    let (text, failure) = why_outcome(&none);
    assert!(text.contains("  Replay time saved: not measured"), "{text}");
    assert!(
        text.contains("No cache attribution: the build's logs were purged (zero log retention)"),
        "{text}"
    );
    assert_eq!(
        failure.as_deref(),
        Some("no cache attribution for vx_2: logs_purged")
    );
}

#[test]
fn log_search_uses_text_null_line_numbers_and_flags_zero_retention() {
    let doc = json!({
        "ok": true, "window": "7d",
        "matches": [
            { "build_id": "vx_1", "repo_id": "app-1", "github_repo": "acme/app", "branch": "main",
              "status": "failed", "created_at": 1_795_900_000.0, "line_no": 812, "level": "error",
              "text": "error: linker command failed", "console_url": "https://c.example/builds/vx_1" },
            { "build_id": "vx_2", "repo_id": "app-1", "github_repo": null, "branch": null,
              "status": "failed", "created_at": 1_795_900_100.0, "line_no": null, "level": null,
              "text": "ld: symbol(s) not found" }
        ],
        "scanned_builds": 14, "skipped_builds": 2, "truncated": true, "zero_log_retention": true
    });
    let text = crate::builds_cli::render_search(&doc);
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[1]
            .starts_with("vx_1      812   error  acme/app  main    error: linker command failed"),
        "{text}"
    );
    assert!(
        lines[2].starts_with("vx_2      -     -      app-1     -       ld: symbol(s) not found"),
        "{text}"
    );
    assert_eq!(lines[3], "Searched 14 builds in the last 7d; 2 builds had no searchable log; results truncated, narrow the query or --window");
    assert!(
        lines[4].starts_with("This workspace has zero log retention"),
        "{text}"
    );
}

#[test]
fn clear_that_hit_the_row_limit_is_incomplete_even_without_partial() {
    // The server moves at most MAX_CACHE_CLEAR_ROWS per call and reports the rest in
    // `remaining_count` with `partial: false`; that is still an unfinished clear.
    let capped = json!({
        "ok": true, "slot_id": "acme", "repo": "acme/app", "kind": "direct_cas",
        "cleared_count": 20000, "reclaimed_bytes": 1_048_576, "pending_deletes": 0,
        "remaining_count": 5000, "partial": false,
        "direct_cas": { "cleared_count": 20000, "reclaimed_bytes": 1_048_576, "pending_deletes": 0, "remaining_count": 5000, "error": null },
        "spm": null
    });
    let (text, failure) = clear_outcome(&capped);
    assert_eq!(
        failure.as_deref(),
        Some("cache clear stopped early (per-call limit): 5000 entries remain; run the command again")
    );
    assert!(
        text.ends_with("5000 entries remain; run the command again"),
        "{text}"
    );
}

#[test]
fn empty_list_without_slot_id_says_all_repositories() {
    // `GET /v1/cache/list` carries no `slot_id`.
    let doc = json!({ "ok": true, "kind": null, "repo": null, "entries": [], "next_cursor": null });
    assert_eq!(render_list(&doc), "No cache entries for all repositories.");
}
