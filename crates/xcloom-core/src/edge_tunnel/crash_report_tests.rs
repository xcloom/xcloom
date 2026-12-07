use super::*;
use serde_json::json;

const PREV: &str = "4B1D3D1A-1F57-4C3B-9D6B-111111111111";
const CURR: &str = "4B1D3D1A-1F57-4C3B-9D6B-222222222222";

fn facts(epoch: &str) -> serde_json::Value {
    json!({
        "process_epoch": epoch,
        "lifecycle": "active",
        "clean_exit": false,
        "debugger_attached": false,
        "baseline_uuid": "1A2B3C4D-0000-1111-2222-333344445555",
        "bundle_build_id": "42",
        "bundle_container": "/var/containers/Bundle/Application/0A0A0A0A-0000-0000-0000-000000000000",
        "os_version": "27.1 (25B5)",
        "boottime_sec": 1_796_000_000u64,
        "launched_at_ms": 1_796_560_000_000u64,
        "last_main_heartbeat_ms": 1_796_560_009_000u64,
        "last_alive_ms": 1_796_560_009_500u64,
        "phys_footprint_bytes": 123_456_789u64,
        "available_memory_bytes": 9_000_000u64,
        "applied_gen": 3
    })
}

/// A recorded `SIGSEGV` in a hot patch, as the device runtime is to send it.
fn signal_report() -> serde_json::Value {
    json!({
        "kind": "crash_report",
        "schema_version": 1,
        "crash_id": format!("{PREV}-1"),
        "install_id": "install-1",
        "previous_session": facts(PREV),
        "current_session": facts(CURR),
        "replay_in_progress": false,
        "consecutive_launch_crashes": 0,
        "rolled_back": false,
        "termination": {"type": "signal", "signal": 11, "code": 1, "addr": 0},
        "crash_info_messages": ["App/V.swift:42: Fatal error: Unexpectedly found nil"],
        "registers": {"pc": 0x1_0400_1000u64, "lr": 0x1_0000_2000u64, "fp": 0x16f0_0000u64, "sp": 0x16ef_fff0u64},
        "frames": [0x1_0400_1000u64, 0x1_0000_2000u64],
        "images": [
            {"uuid": "1A2B3C4D-0000-1111-2222-333344445555", "load_addr": 0x1_0000_0000u64, "vm_size": 0x10_0000u64},
            {"uuid": "AAAAAAAA-0000-1111-2222-333344445555", "load_addr": 0x1_0400_0000u64, "vm_size": 0x8000u64}
        ],
        "ring": {"head": 900, "dropped": 388, "records": [
            {"t_ms": 1_796_560_009_000u64, "tid": 259, "src": "kernel", "text": "patch 3 applied"}
        ]},
        "truncated": false
    })
}

fn parse(v: &serde_json::Value) -> Result<CrashReport, CrashReportError> {
    CrashReport::from_slice(&serde_json::to_vec(v).unwrap())
}

#[test]
fn a_recorded_crash_parses_round_trips_and_maps_frames_to_images() {
    let r = parse(&signal_report()).unwrap();
    assert_eq!(r.crash_id.process_epoch(), PREV);
    assert_eq!(r.source, CrashSource::Recorder);
    assert_eq!(
        r.termination,
        Some(Termination::Signal {
            signal: 11,
            code: 1,
            addr: 0
        })
    );
    assert_eq!(
        r.image_for(r.frames[0]).map(|i| i.uuid.as_str()),
        Some("AAAAAAAA-0000-1111-2222-333344445555")
    );
    assert_eq!(r.image_for(0x2_0000_0000), None);
    assert_eq!(
        CrashReport::from_slice(&r.to_payload().unwrap()).unwrap(),
        r
    );

    // A process that vanished has no termination; an exception keeps its SIGABRT.
    let mut vanished = signal_report();
    vanished.as_object_mut().unwrap().remove("termination");
    assert_eq!(parse(&vanished).unwrap().termination, None);
    let mut exc = signal_report();
    exc["termination"] = json!({"type": "exception", "name": "NSRangeException", "reason": "index 3 beyond bounds", "signal": 6});
    assert!(matches!(
        parse(&exc).unwrap().termination,
        Some(Termination::Exception {
            signal: Some(6),
            ..
        })
    ));
}

#[test]
fn crash_ids_name_the_owning_process() {
    let id = CrashId::parse(&format!("{PREV}-17")).unwrap();
    assert_eq!(id.process_epoch(), PREV);
    for bad in [
        "",
        "-1",
        "abc",
        "abc-",
        "abc-x1",
        "a b-1",
        &format!("{}-1", "e".repeat(65)),
    ] {
        assert!(CrashId::parse(bad).is_err(), "{bad:?}");
    }
    // A recorder report is named by the crashed process.
    let mut v = signal_report();
    v["crash_id"] = json!(format!("{CURR}-1"));
    assert!(parse(&v).is_err());
    // A MetricKit report by the process that received it, with a MetricKit termination.
    let mut mk = signal_report();
    mk["source"] = json!("metrickit");
    mk["crash_id"] = json!(format!("{CURR}-1"));
    mk["termination"] = json!({"type": "metrickit", "signal": 9, "termination_reason": "Namespace RUNNINGBOARD, Code 0x8badf00d"});
    assert_eq!(parse(&mk).unwrap().source, CrashSource::Metrickit);
    let mut mk_no_term = mk.clone();
    mk_no_term.as_object_mut().unwrap().remove("termination");
    assert!(parse(&mk_no_term).is_err());
    let mut rec_mk_term = signal_report();
    rec_mk_term["termination"] = mk["termination"].clone();
    assert!(parse(&rec_mk_term).is_err());
}

type Edit = Box<dyn Fn(&mut serde_json::Value)>;

#[test]
fn every_limit_and_mismatch_fails_closed() {
    let cases: Vec<(&str, Edit)> = vec![
        ("schema 2", Box::new(|v| v["schema_version"] = json!(2))),
        ("wrong kind", Box::new(|v| v["kind"] = json!("voice_pin"))),
        (
            "no kind",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("kind");
            }),
        ),
        (
            "empty install_id",
            Box::new(|v| v["install_id"] = json!(" ")),
        ),
        (
            "same process twice",
            Box::new(|v| v["current_session"]["process_epoch"] = json!(PREV)),
        ),
        (
            "bad baseline",
            Box::new(|v| v["previous_session"]["baseline_uuid"] = json!("nope")),
        ),
        (
            "unknown lifecycle",
            Box::new(|v| v["previous_session"]["lifecycle"] = json!("zombie")),
        ),
        (
            "too many frames",
            Box::new(|v| v["frames"] = json!(vec![1u64; MAX_FRAMES + 1])),
        ),
        (
            "empty image",
            Box::new(|v| v["images"][0]["vm_size"] = json!(0)),
        ),
        (
            "overflowing image",
            Box::new(|v| {
                v["images"][0]["load_addr"] = json!(u64::MAX);
            }),
        ),
        (
            "long ring line",
            Box::new(|v| {
                v["ring"]["records"][0]["text"] = json!("x".repeat(MAX_RING_TEXT_BYTES + 1))
            }),
        ),
        (
            "long message",
            Box::new(|v| v["crash_info_messages"] = json!(["m".repeat(MAX_MESSAGE_BYTES + 1)])),
        ),
        (
            "too many messages",
            Box::new(|v| v["crash_info_messages"] = json!(vec!["m"; MAX_CRASH_INFO_MESSAGES + 1])),
        ),
        (
            "long stdio",
            Box::new(|v| v["stdio_tail"] = json!("s".repeat(MAX_STDIO_TAIL_BYTES + 1))),
        ),
    ];
    for (name, edit) in cases {
        let mut v = signal_report();
        edit(&mut v);
        assert!(parse(&v).is_err(), "{name} must be rejected");
    }
    let mut big = signal_report();
    big["stdio_tail"] = json!("s".repeat(MAX_CRASH_REPORT_BYTES));
    let err = parse(&big).unwrap_err().to_string();
    assert!(err.contains("limit"), "{err}");
    assert!(CrashReport::from_slice(b"not json").is_err());
}
