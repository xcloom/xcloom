use super::*;
use crate::trace::BuildTraceSpan;

fn span(id: &str, target: &str, category: &str, cached: bool) -> BuildTraceSpan {
    BuildTraceSpan {
        id: id.into(),
        name: format!("Compile {target}/Secret.swift"),
        category: category.into(),
        target: target.into(),
        file: Some("/Users/dev/SecretApp/Secret.swift".into()),
        start_ms: 1.0,
        duration_ms: 20.0,
        cached,
        lane: 2,
        max_rss_bytes: None,
        cpu_time_ms: None,
    }
}

fn report() -> BuildTraceReport {
    BuildTraceReport {
        schema_version: 1,
        engine: "direct".into(),
        recorded_at_unix: 1_700_000_000,
        repo: Some("acme/SecretApp".into()),
        scheme: Some("SecretApp".into()),
        total_wall_ms: 120.0,
        critical_path_ms: 90.0,
        critical_path_spans: vec!["direct-001".into()],
        spans: vec![
            span("direct-001", "SecretApp", "compile-swift", false),
            span("direct-002", "SecretKit", "made-up-category", true),
        ],
        target_breakdown: Vec::new(),
        slowest_files: Vec::new(),
        slow_typechecks: Vec::new(),
        peak_rss_bytes: None,
        rss_reported_spans: 0,
        top_memory_spans: Vec::new(),
        build_result: None,
        uncovered_wall_ms: None,
        warnings: Vec::new(),
    }
}

/// The projection keeps timings and cache flags, maps categories onto the closed set, marks the
/// critical path, and leaves no repository, target, file, or span name in the line.
#[test]
fn dag_trace_line_is_a_hashed_projection_of_the_report() {
    let key = TraceKey::from_bytes([7; 32]);
    let line = dag_trace_line(&report(), &key);
    assert_eq!(line.engine, "direct");
    assert_eq!(line.ts_ms, 1_700_000_000_000);
    assert_eq!(line.nodes.len(), 2);
    assert_eq!(line.nodes[0].kind, "compile-swift");
    assert_eq!(line.nodes[1].kind, "other");
    assert!(line.nodes[0].critical && !line.nodes[1].critical);
    assert!(!line.nodes[0].cache_hit && line.nodes[1].cache_hit);
    assert_eq!(line.nodes[0].node_hash.len(), 16);
    assert_ne!(line.nodes[0].target_hash, line.nodes[1].target_hash);

    let json = serde_json::to_string(&line).unwrap();
    for leaked in [
        "SecretApp",
        "SecretKit",
        "acme",
        "Secret.swift",
        "/Users",
        "direct-00",
    ] {
        assert!(!json.contains(leaked), "{leaked} leaked into {json}");
    }
    // Same key, same hashes (lines join across builds); another key, other hashes.
    assert_eq!(dag_trace_line(&report(), &key), line);
    let other = dag_trace_line(&report(), &TraceKey::from_bytes([8; 32]));
    assert_ne!(other.build_hash, line.build_hash);
}

#[test]
fn trace_key_is_created_once_private_and_reused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("traces");
    let a = TraceKey::load_or_create(&dir).unwrap();
    let b = TraceKey::load_or_create(&dir).unwrap();
    assert_eq!(a.hash("k"), b.hash("k"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(KEY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    fs::write(dir.join(KEY_FILE), b"short").unwrap();
    assert!(TraceKey::load_or_create(&dir).is_err());
}

#[test]
fn write_build_appends_hashed_cas_lines_and_one_dag_line() {
    let tmp = tempfile::tempdir().unwrap();
    let events = vec![
        CasEvent {
            ts_ms: 5,
            op: CasOp::GetHit,
            bucket: "clang".into(),
            name: "abc123.o".into(),
            bytes: Some(40),
            meta: PublishMeta::measured(900, 3),
        },
        CasEvent {
            ts_ms: 6,
            op: CasOp::GetMiss,
            bucket: "link".into(),
            name: "def456".into(),
            bytes: None,
            meta: PublishMeta::default(),
        },
    ];
    assert_eq!(write_build(tmp.path(), &report(), (events, 2)).unwrap(), 4);
    assert_eq!(
        write_build(tmp.path(), &report(), (Vec::new(), 0)).unwrap(),
        1
    );

    let cas = fs::read_to_string(tmp.path().join("cas-trace.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = cas
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["op"], "get_hit");
    assert_eq!(lines[0]["bucket"], "clang");
    assert_eq!(lines[0]["producer_wall_ms"], 900);
    assert_eq!(lines[0]["producer_outputs"], 3);
    assert_eq!(lines[1]["op"], "get_miss");
    assert!(lines[1].get("producer_wall_ms").is_none());
    assert_eq!(lines[2]["op"], "dropped");
    assert_eq!(lines[2]["count"], 2);
    assert!(!cas.contains("abc123") && !cas.contains("def456"));

    let dag = fs::read_to_string(tmp.path().join("dag-trace.jsonl")).unwrap();
    assert_eq!(dag.lines().count(), 2);
}

#[test]
fn append_stream_rotates_past_the_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("cas-trace.jsonl");
    let f = fs::File::create(&path).unwrap();
    f.set_len(MAX_STREAM_BYTES).unwrap();
    append_stream(tmp.path(), CAS_STREAM, b"{}\n").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"{}\n");
    assert_eq!(
        fs::metadata(tmp.path().join("cas-trace.1.jsonl"))
            .unwrap()
            .len(),
        MAX_STREAM_BYTES
    );
}

#[test]
fn buckets_are_cache_directory_tokens() {
    assert_eq!(bucket_of(Path::new("/c/clang/k.o")), "clang");
    assert_eq!(
        bucket_of(Path::new("/c/perfile-swift/objs/k.o")),
        "perfile-swift"
    );
    assert_eq!(bucket_of(Path::new("/c/My Project/k.o")), "other");
    let key = "ab".repeat(32);
    assert_eq!(
        bucket_of(&Path::new("/c/link").join(&key).join("bin")),
        "link"
    );
    assert_eq!(
        bucket_of(&Path::new("/c/swift-2pass").join(&key)),
        "swift-2pass"
    );
    assert_eq!(bucket_of(Path::new("k.o")), "other");
}

#[test]
fn buffer_is_bounded_and_counts_drops() {
    let mut buf = CasBuffer::default();
    let ev = CasEvent {
        ts_ms: 1,
        op: CasOp::Put,
        bucket: "clang".into(),
        name: "k".into(),
        bytes: None,
        meta: PublishMeta::default(),
    };
    for _ in 0..MAX_BUFFERED_CAS_EVENTS + 3 {
        push_bounded(&mut buf, ev.clone());
    }
    assert_eq!(buf.events.len(), MAX_BUFFERED_CAS_EVENTS);
    assert_eq!(buf.dropped, 3);
}
