//! Contract between the events this CLI can produce and the ingestion edge's validator
//! (`deploy/cloudflare-telemetry/src/validate.ts`), the sender's stdin bound, and the opt-in
//! precedence matrix.
//!
//! `cli_event_samples_match_the_edge_fixture` writes nothing by default: it compares the samples
//! with the committed fixture that the edge's Node tests validate
//! (`deploy/cloudflare-telemetry/test/fixtures/cli-events.json`). After changing an event field
//! or a normalizer, regenerate it with `XCLOOM_UPDATE_TELEMETRY_FIXTURE=1` and run the Node tests.

use super::*;
use serde_json::json;

#[cfg(feature = "cloud-server")]
const FIXTURE_REL: &str = "../../deploy/cloudflare-telemetry/test/fixtures/cli-events.json";

fn fixed(mut ev: TelemetryEvent) -> TelemetryEvent {
    ev.install_id = "3f2b8c1e-9a4d-4e7f-8b21-6c5d0e9f1a2b".into();
    ev.event_ts = 1_764_547_200;
    ev.xcloom_version = "0.10.0".into();
    ev.os = "macos".into();
    ev.os_version = "26.6".into();
    ev.arch = "aarch64".into();
    ev.xcode_major = Some(27);
    ev.is_ci = false;
    ev
}

#[cfg(feature = "cloud-server")]
fn event(surface: &str, command: &str, error: Option<&str>, extra: TelemetryExtra) -> Value {
    let ev = fixed(build_event(
        String::new(),
        surface,
        command,
        1_250,
        i32::from(error.is_some()),
        error,
        extra,
    ));
    serde_json::to_value(ev).unwrap()
}

/// A direct-engine build result with every measured field the CLI reads.
fn direct_result(pcm_outcome: &str, swift_targets: (u64, u64)) -> Value {
    json!({
        "engine": "direct",
        "cache_hits": 120,
        "cache_misses": 4,
        "phase_timings_ms": {
            "plan_ms": 3, "spm_ms": 0, "compile_ms": 812, "assets_ms": 41,
            "link_ms": 96, "bundle_sign_ms": 58, "dsym_ms": 0
        },
        "compiled_swift_targets": swift_targets.0,
        "cached_swift_targets": swift_targets.1,
        "cas_hits_with_cost": 37,
        "cas_saved_recompute_ms": 4_410,
        "perf_audit": {
            "pcm": {
                "outcome": pcm_outcome,
                "primary_buckets_built": 2,
                "aux_dep_buckets_built": 5
            },
            "cas": { "pull_ms": 230, "push_mode": "overlap", "push_ms": 640 },
            "fallbacks": []
        }
    })
}

#[cfg(feature = "cloud-server")]
fn build_extra(res: &Value, engine: &'static str, remote_cas: &'static str) -> TelemetryExtra {
    TelemetryExtra {
        engine: Some(engine),
        remote_cas: Some(remote_cas),
        cas_hits: res["cache_hits"].as_u64(),
        cas_misses: res["cache_misses"].as_u64(),
        perf: build_perf_from_result(res),
        ..TelemetryExtra::default()
    }
}

/// One event for every value each enum field can take, the plain v0.10.0 shape, and the largest
/// event the CLI can build.
#[cfg(feature = "cloud-server")]
fn samples() -> Vec<Value> {
    let mut out = vec![event("cli", "doctor", None, TelemetryExtra::default())];
    let mut ephemeral = event("cli", "doctor", None, TelemetryExtra::default());
    ephemeral["install_id"] = json!(EPHEMERAL_ENV_INSTALL_ID);
    out.push(ephemeral);
    out.push(event(
        "mcp",
        "xcloom_build",
        Some("XCLOOM-CAR-UNSUPPORTED"),
        TelemetryExtra::default(),
    ));
    let pcm = ["hit", "warm", "miss", "disabled"];
    let swift_counts = [(1, 0), (2, 3), (4, 16), (20, 30), (0, 51)];
    let remote = ["none", "byo", "cloud"];
    for (i, outcome) in pcm.iter().enumerate() {
        for (j, counts) in swift_counts.iter().enumerate() {
            let res = direct_result(outcome, *counts);
            let extra = build_extra(&res, "direct", remote[(i + j) % remote.len()]);
            out.push(event("cli", "build", None, extra));
        }
    }
    // The xcodebuild engine reports no direct-engine timings; a remote CAS still has its own.
    let mut xcb = direct_result("miss", (3, 3));
    xcb["engine"] = json!("xcodebuild");
    out.push(event(
        "cli",
        "build",
        None,
        build_extra(&xcb, "xcodebuild", "byo"),
    ));
    for slim in ["safe", "app-aware", "stock"] {
        let extra = TelemetryExtra {
            slim_mode: Some(slim),
            ..TelemetryExtra::default()
        };
        out.push(event("cli", "sim.boot", None, extra));
    }
    for reason in FALLBACK_REASON_SAMPLES {
        let extra = TelemetryExtra {
            engine: Some("xcodebuild"),
            fallback_reason_code: normalize_fallback_reason_code(Some(reason)),
            ..TelemetryExtra::default()
        };
        out.push(event("cli", "build", None, extra));
    }
    out.push(serde_json::to_value(largest_event()).unwrap());
    out
}

/// Inputs that reach every code `normalize_fallback_reason_code` returns.
#[cfg(feature = "cloud-server")]
const FALLBACK_REASON_SAMPLES: &[&str] = &[
    "untrusted PR",
    "no compatible slice in Sparkle.xcframework",
    "archive requested",
    "Release configuration",
    "standalone Package.swift",
    "package outside workspace_root",
    "device signing profile required",
    "uitest bundle",
    "Run Script phase",
    "xcodebuild requested",
    "something new",
];

/// The largest event the CLI can build: every optional field set, every string at its longest,
/// every number at the largest value the CLI sends.
fn largest_event() -> TelemetryEvent {
    let max = MAX_SAFE_INTEGER;
    let ev = build_event(
        String::new(),
        "cli",
        &"x".repeat(64),
        max,
        i32::MIN,
        Some(&"E".repeat(64)),
        TelemetryExtra {
            engine: Some("xcodebuild"),
            fallback_reason_code: Some("package_outside_workspace_root"),
            slim_mode: Some("app-aware"),
            remote_cas: Some("cloud"),
            cas_hits: Some(max),
            cas_misses: Some(max),
            perf: BuildPerf {
                compile_ms: Some(max),
                link_ms: Some(max),
                assets_ms: Some(max),
                cas_pull_ms: Some(max),
                cas_push_ms: Some(max),
                cas_saved_recompute_ms: Some(max),
                pcm_outcome: Some("disabled".into()),
                primary_buckets_built: Some(MAX_COUNT),
                aux_dep_buckets_built: Some(MAX_COUNT),
                swift_target_count_bucket: Some("21-50".into()),
                bundle_sign_ms: Some(max),
                cas_hits_with_cost: Some(max),
            },
        },
    );
    TelemetryEvent {
        xcloom_version: "0.10.0-rc.1+".to_string() + &"f".repeat(20),
        os_version: "9".repeat(16),
        xcode_major: Some(999),
        ..fixed(ev)
    }
}

// The edge worker that validates these events lives in the hosted deploy tree, which only the
// commercial build carries; that build compiles `cloud-server` and runs this contract check.
#[cfg(feature = "cloud-server")]
#[test]
fn cli_event_samples_match_the_edge_fixture() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_REL);
    let doc = json!({
        "comment": "Generated by crates/xcloom-cli/src/telemetry_contract_tests.rs; validated by test/contract.test.mjs.",
        "ephemeral_env_install_id": EPHEMERAL_ENV_INSTALL_ID,
        "collected_fields": COLLECTED_FIELDS,
        "events": samples(),
    });
    let rendered = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    if std::env::var_os("XCLOOM_UPDATE_TELEMETRY_FIXTURE").is_some() {
        fs::write(&path, &rendered).unwrap();
    }
    let committed = fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == rendered,
        "{} is out of date with the CLI's events; regenerate with \
         XCLOOM_UPDATE_TELEMETRY_FIXTURE=1 and run `npm test` in deploy/cloudflare-telemetry",
        path.display()
    );
    // Every key an event carries is collected, and every collected key appears in a sample.
    let events = doc["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["install_id"].as_str() == Some(EPHEMERAL_ENV_INSTALL_ID)),
        "edge fixture must include a sample carrying EPHEMERAL_ENV_INSTALL_ID"
    );
    for field in COLLECTED_FIELDS {
        assert!(
            events.iter().any(|e| e.get(*field).is_some()),
            "{field} never appears in a sample"
        );
    }
    for e in events {
        for key in e.as_object().unwrap().keys() {
            assert!(COLLECTED_FIELDS.contains(&key.as_str()), "{key}");
        }
    }
}

#[test]
fn largest_event_and_sender_payload_fit_the_stdin_bound() {
    let ev = largest_event();
    let event_bytes = serde_json::to_vec(&ev).unwrap().len();
    assert!(event_bytes < 4096, "event is {event_bytes} bytes");
    let payload = DetachedSenderPayload {
        endpoint: DEFAULT_TELEMETRY_ENDPOINT.to_string(),
        event: ev.clone(),
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap().len() as u64;
    assert!(
        payload_bytes < MAX_SENDER_PAYLOAD_BYTES,
        "sender payload is {payload_bytes} bytes"
    );
    // The sender parses what it reads back into the same event.
    let back: DetachedSenderPayload =
        serde_json::from_slice(&serde_json::to_vec(&payload).unwrap()).unwrap();
    assert_eq!(back.event, ev);
}

/// Each scalar comes from one measured field; anything absent, out of range, or outside a closed
/// enum is left out, never sent as 0.
#[test]
fn build_perf_reads_only_measured_fields() {
    let full = build_perf_from_result(&direct_result("WARM", (2, 1)));
    assert_eq!(
        full,
        BuildPerf {
            compile_ms: Some(812),
            link_ms: Some(96),
            assets_ms: Some(41),
            cas_pull_ms: Some(230),
            cas_push_ms: Some(640),
            cas_saved_recompute_ms: Some(4_410),
            pcm_outcome: Some("warm".into()),
            primary_buckets_built: Some(2),
            aux_dep_buckets_built: Some(5),
            swift_target_count_bucket: Some("2-5".into()),
            bundle_sign_ms: Some(58),
            cas_hits_with_cost: Some(37),
        }
    );

    let cases: &[(&str, Value, BuildPerf)] = &[
        ("empty result", json!({}), BuildPerf::default()),
        (
            "xcodebuild engine: no direct-engine fields even if present",
            {
                let mut r = direct_result("bogus", (1, 1));
                r["engine"] = json!("xcodebuild");
                r
            },
            BuildPerf {
                cas_pull_ms: Some(230),
                cas_push_ms: Some(640),
                primary_buckets_built: Some(2),
                aux_dep_buckets_built: Some(5),
                ..BuildPerf::default()
            },
        ),
        (
            "no remote cache, no pcm section, zero Swift targets, no costed hits",
            json!({
                "engine": "direct",
                "phase_timings_ms": { "compile_ms": 0, "link_ms": 7 },
                "compiled_swift_targets": 0,
                "cached_swift_targets": 0,
                "cas_hits_with_cost": 0,
                "cas_saved_recompute_ms": 0,
                "perf_audit": { "fallbacks": [] }
            }),
            BuildPerf {
                compile_ms: Some(0),
                link_ms: Some(7),
                ..BuildPerf::default()
            },
        ),
        (
            "values past the edge's bounds and a missing Swift count",
            json!({
                "engine": "direct",
                "phase_timings_ms": { "compile_ms": u64::MAX },
                "compiled_swift_targets": 3,
                "perf_audit": { "pcm": { "outcome": "hit", "primary_buckets_built": 2_000_000 } }
            }),
            BuildPerf {
                pcm_outcome: Some("hit".into()),
                ..BuildPerf::default()
            },
        ),
    ];
    for (name, res, want) in cases {
        assert_eq!(&build_perf_from_result(res), want, "{name}");
    }
}

#[test]
fn swift_target_buckets_cover_the_edge_enum() {
    let table = [
        (0, None),
        (1, Some("1")),
        (2, Some("2-5")),
        (5, Some("2-5")),
        (6, Some("6-20")),
        (20, Some("6-20")),
        (21, Some("21-50")),
        (50, Some("21-50")),
        (51, Some("51+")),
        (u64::MAX, Some("51+")),
    ];
    for (n, want) in table {
        assert_eq!(swift_target_count_bucket(n), want, "{n}");
    }
    for (raw, want) in [
        (Some(" Hit "), Some("hit")),
        (Some("warm"), Some("warm")),
        (Some("MISS"), Some("miss")),
        (Some("disabled"), Some("disabled")),
        (Some("partial"), None),
        (None, None),
    ] {
        assert_eq!(normalize_pcm_outcome(raw), want, "{raw:?}");
    }
}

#[test]
fn local_log_appends_private_lines_and_rotates_at_half_the_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("telemetry/events.jsonl");
    let ev = largest_event();
    append_local_log(&path, &ev).unwrap();
    append_local_log(&path, &ev).unwrap();
    let body = fs::read_to_string(&path).unwrap();
    assert_eq!(body.lines().count(), 2);
    let back: TelemetryEvent = serde_json::from_str(body.lines().next().unwrap()).unwrap();
    assert_eq!(back, ev);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // At half the cap the live file moves to `events.1.jsonl`, replacing the older one.
    fs::write(path.with_file_name("events.1.jsonl"), b"old\n").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(LOCAL_LOG_MAX_BYTES / 2)
        .unwrap();
    append_local_log(&path, &ev).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
    assert_eq!(
        fs::metadata(path.with_file_name("events.1.jsonl"))
            .unwrap()
            .len(),
        LOCAL_LOG_MAX_BYTES / 2
    );
}

/// Exhaustive pure precedence contract for opt-in telemetry: default-off,
/// `XCLOOM_TELEMETRY=1/0/false`, legacy vs explicit-consent persisted config, fail-closed invalid
/// config, and unconditional overrides (`DO_NOT_TRACK`, `XCLOOM_NO_TELEMETRY`, `CI`). Exercises
/// [`effective_status_for_load_with_env`] directly without mutating process environment state.
#[test]
fn opt_in_precedence_matrix_is_fail_closed() {
    let cfg_on = ConfigLoad::Loaded(TelemetryConfig {
        enabled: true,
        install_id: generate_uuid_v4(),
        notice_shown: true,
        consent_version: Some(OPT_IN_CONSENT_VERSION),
    });
    let cfg_legacy_on = ConfigLoad::Loaded(TelemetryConfig {
        enabled: true,
        install_id: generate_uuid_v4(),
        notice_shown: false,
        consent_version: None,
    });
    let cfg_off = ConfigLoad::Loaded(TelemetryConfig {
        enabled: false,
        install_id: generate_uuid_v4(),
        notice_shown: true,
        consent_version: None,
    });
    let cfg_invalid = ConfigLoad::Invalid("corrupt json".to_string());

    struct Case<'a> {
        name: &'a str,
        load: &'a ConfigLoad,
        opt_in: Option<&'a str>,
        dnt: Option<&'a str>,
        no_tel: Option<&'a str>,
        is_ci: bool,
        want: bool,
    }

    let missing = ConfigLoad::Missing;
    let cases = [
        Case {
            name: "fresh unset",
            load: &missing,
            opt_in: None,
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "fresh env 0",
            load: &missing,
            opt_in: Some("0"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "fresh env 1",
            load: &missing,
            opt_in: Some("1"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: true,
        },
        Case {
            name: "fresh env 1 + DNT",
            load: &missing,
            opt_in: Some("1"),
            dnt: Some("1"),
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "fresh env 1 + NO_TEL",
            load: &missing,
            opt_in: Some("1"),
            dnt: None,
            no_tel: Some("1"),
            is_ci: false,
            want: false,
        },
        Case {
            name: "fresh env 1 + CI",
            load: &missing,
            opt_in: Some("1"),
            dnt: None,
            no_tel: None,
            is_ci: true,
            want: false,
        },
        Case {
            name: "invalid config + env 1 fails closed",
            load: &cfg_invalid,
            opt_in: Some("1"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "legacy auto-created enabled=true stays off without explicit opt-in",
            load: &cfg_legacy_on,
            opt_in: None,
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "legacy auto-created enabled=true allows explicit env 1",
            load: &cfg_legacy_on,
            opt_in: Some("1"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: true,
        },
        Case {
            name: "persisted off",
            load: &cfg_off,
            opt_in: None,
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted off beats env 1",
            load: &cfg_off,
            opt_in: Some("1"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted explicit opt-in",
            load: &cfg_on,
            opt_in: None,
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: true,
        },
        Case {
            name: "persisted explicit opt-in + empty env is neutral",
            load: &cfg_on,
            opt_in: Some(""),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: true,
        },
        Case {
            name: "persisted explicit opt-in + XCLOOM_TELEMETRY=0",
            load: &cfg_on,
            opt_in: Some("0"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted explicit opt-in + XCLOOM_TELEMETRY=false",
            load: &cfg_on,
            opt_in: Some("false"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted explicit opt-in + XCLOOM_TELEMETRY=off",
            load: &cfg_on,
            opt_in: Some("off"),
            dnt: None,
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted explicit opt-in + DNT",
            load: &cfg_on,
            opt_in: None,
            dnt: Some("1"),
            no_tel: None,
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted explicit opt-in + NO_TEL",
            load: &cfg_on,
            opt_in: None,
            dnt: None,
            no_tel: Some("1"),
            is_ci: false,
            want: false,
        },
        Case {
            name: "persisted explicit opt-in + CI",
            load: &cfg_on,
            opt_in: None,
            dnt: None,
            no_tel: None,
            is_ci: true,
            want: false,
        },
    ];

    for c in cases {
        let env_flags = TelemetryEnvFlags::from_raw(c.opt_in, c.dnt, c.no_tel, c.is_ci);
        let (got, reason) = effective_status_for_load_with_env(c.load, env_flags);
        assert_eq!(got, c.want, "case `{}`: reason={reason:?}", c.name);
        assert_eq!(got, reason.is_none(), "case `{}`: reason parity", c.name);
        let eff_id = effective_install_id(c.load, env_flags);
        assert_eq!(
            eff_id.is_some(),
            got,
            "case `{}`: install_id parity",
            c.name
        );
        if got {
            match c.load {
                ConfigLoad::Missing => assert_eq!(eff_id, Some(EPHEMERAL_ENV_INSTALL_ID)),
                ConfigLoad::Loaded(cfg) => assert_eq!(eff_id, Some(cfg.install_id.as_str())),
                ConfigLoad::Invalid(_) => unreachable!(),
            }
        }
    }
}
