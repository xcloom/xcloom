use super::status_wait::*;
use clap::{CommandFactory, FromArgMatches, Parser};
use xcloom_sim::tunnel_room::wait::{TunnelWaitErrorKind, WaitTargets};

fn parse_args(argv: &[&str]) -> std::result::Result<TunnelWaitArgs, clap::Error> {
    let cmd = <TunnelWaitArgs as clap::Args>::augment_args(clap::Command::new("wait"));
    let m = cmd.try_get_matches_from(std::iter::once("wait").chain(argv.iter().copied()))?;
    TunnelWaitArgs::from_arg_matches(&m)
}

fn targets(argv: &[&str]) -> std::result::Result<WaitTargets, String> {
    let a = parse_args(argv).map_err(|e| e.to_string())?;
    resolve_wait_targets(&a.for_events, a.wait_seq, a.since_seq)
}

#[test]
fn for_flag_defaults_aliases_and_repeats() {
    let t = |paired, ack_seq, pin, trace, crash| WaitTargets {
        paired,
        ack_seq,
        pin,
        trace,
        crash,
    };
    let cases: [(&[&str], WaitTargets); 10] = [
        (&[], t(true, None, false, false, false)),
        (&["--wait-seq", "7"], t(false, Some(7), false, false, false)),
        (&["--for", "pin"], t(false, None, true, false, false)),
        // `feedback` is what a person sends; a crash is not part of it.
        (&["--for", "feedback"], t(false, None, true, true, false)),
        (&["--for", "any"], t(true, None, true, true, true)),
        (&["--for", "crash"], t(false, None, false, false, true)),
        (
            &["--for", "crash", "--since-seq", "3"],
            t(false, None, false, false, true),
        ),
        (&["--for", "pin,trace"], t(false, None, true, true, false)),
        (
            &["--for", "paired", "--for", "trace"],
            t(true, None, false, true, false),
        ),
        (
            &["--for", "ack,pin", "--wait-seq", "3", "--since-seq", "2"],
            t(false, Some(3), true, false, false),
        ),
    ];
    for (argv, want) in cases {
        assert_eq!(targets(argv), Ok(want), "{argv:?}");
    }
}

#[test]
fn for_flag_rejects_unknown_values_and_meaningless_combinations() {
    let err = parse_args(&["--for", "pairing"]).unwrap_err();
    assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue, "{err}");
    let rendered = err.to_string();
    assert!(
        rendered.contains("possible values:") && rendered.contains("paired"),
        "invalid --for must show possible values: {rendered}"
    );
    assert!(
        rendered.contains("tip: a similar value exists: 'paired'"),
        "invalid --for typo must preserve clap suggestion tip: {rendered}"
    );
    let err = parse_args(&["--for", "pin,bogus"]).unwrap_err();
    assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue, "{err}");

    for (argv, needle) in [
        (&["--for", "ack"][..], "--wait-seq N"),
        (
            &["--for", "pin", "--wait-seq", "2"][..],
            "only applies to `--for ack`",
        ),
        (&["--since-seq", "4"][..], "--since-seq"),
        (&["--for", "paired", "--since-seq", "4"][..], "--since-seq"),
    ] {
        let err = targets(argv).unwrap_err();
        assert!(err.contains(needle), "{argv:?}: {err}");
    }
}

#[test]
fn tunnel_help_lists_wait_and_the_full_cli_parses_it() {
    // The full `Cli` needs about 2 MiB of stack in debug builds; give it room.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(|| {
            let mut cli = crate::Cli::command();
            let tunnel = cli.find_subcommand_mut("tunnel").expect("tunnel");
            let wait = tunnel.find_subcommand_mut("wait").expect("tunnel wait");
            let help = wait.render_long_help().to_string();
            for flag in [
                "--room-id",
                "--for",
                "--wait-seq",
                "--since-seq",
                "--artifacts-dir",
                "--timeout",
                "--json",
                "feedback",
                "crash",
            ] {
                assert!(help.contains(flag), "{flag} missing from:\n{help}");
            }
            let parsed = crate::Cli::try_parse_from([
                "xcloom",
                "tunnel",
                "wait",
                "--room-id",
                "rm_1",
                "--for",
                "feedback",
                "--json",
            ])
            .expect("parses");
            let crate::Commands::Tunnel(t) = parsed.cmd else {
                panic!("expected tunnel");
            };
            let crate::tunnel_cli::TunnelSub::Wait(w) = t.sub else {
                panic!("expected tunnel wait");
            };
            assert!(w.json);
            assert_eq!(w.for_events, [WaitFor::Feedback]);
            assert!(
                crate::Cli::try_parse_from(["xcloom", "tunnel", "wait", "--for", "x"]).is_err()
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn wait_error_maps_to_cli_error_codes_and_exit_codes() {
    for (kind, want_code, want_exit) in [
        (TunnelWaitErrorKind::UsageError, "usage_error", 2),
        (
            TunnelWaitErrorKind::InvalidArguments,
            "invalid_arguments",
            1,
        ),
        (TunnelWaitErrorKind::Timeout, "timeout", 1),
        (TunnelWaitErrorKind::Interrupted, "interrupted", 1),
    ] {
        let mapped = map_wait_err(TunnelWaitError::err(kind, "msg"));
        assert_eq!(crate::output::error_code(&mapped), want_code);
        assert_eq!(crate::output::error_exit_code(&mapped), want_exit);
    }
}

/// The terminal line for every event kind, as `xcloom tunnel wait` prints it without `--json`.
#[test]
fn event_lines_name_the_event_its_files_and_the_next_command() {
    use serde_json::{json, Value};

    let device = |approved: Option<bool>| {
        let mut status = json!({"device_fingerprint": "AB12 CD34"});
        if let Some(a) = approved {
            status["device_approved"] = json!(a);
        }
        status
    };
    let table: [(Value, &str); 6] = [
        (
            json!({"event": "paired", "room_id": "rm_9", "elapsed_ms": 1_500,
                   "status": device(Some(true))}),
            "xcloom tunnel wait: device paired in room rm_9 (device AB12 CD34, approved) after 1.5 s",
        ),
        (
            json!({"event": "paired", "room_id": "rm_9", "elapsed_ms": 0, "status": device(None)}),
            "xcloom tunnel wait: device paired in room rm_9 (device AB12 CD34, not approved yet) after 0.0 s",
        ),
        (
            json!({"event": "ack", "room_id": "rm_9", "wait_seq": 5, "elapsed_ms": 300,
                   "status": device(Some(false))}),
            "xcloom tunnel wait: device reached seq 5 in room rm_9 (device AB12 CD34, not approved yet) after 0.3 s",
        ),
        (
            json!({"event": "pin", "room_id": "rm_9", "seq": 3, "elapsed_ms": 2_000,
                   "summary": "pin at App/ContentView.swift:12: make the title blue",
                   "artifact_path": "/art/voice-pins/pin_1.json",
                   "voice_path": "/art/voice-pins/pin_1.m4a"}),
            "xcloom tunnel wait: pin #3 after 2.0 s: pin at App/ContentView.swift:12: make the title blue\n  file : /art/voice-pins/pin_1.json\n  voice: /art/voice-pins/pin_1.m4a\n  next : xcloom tunnel wait --room-id rm_9 --for feedback --since-seq 3",
        ),
        (
            json!({"event": "trace", "room_id": "rm_9", "seq": 4, "elapsed_ms": 300,
                   "summary": "trace on feat/title: 1 UI step, 0 network exchanges, 0 values redacted",
                   "artifact_path": "/art/repro-capsules/cap_1.xclr",
                   "meta_path": "/art/repro-capsules/cap_1.meta.json"}),
            "xcloom tunnel wait: trace #4 after 0.3 s: trace on feat/title: 1 UI step, 0 network exchanges, 0 values redacted\n  file : /art/repro-capsules/cap_1.xclr\n  next : xcloom tunnel wait --room-id rm_9 --for feedback --since-seq 4",
        ),
        (
            json!({"event": "crash", "room_id": "rm_9", "seq": 5, "elapsed_ms": 0,
                   "summary": "crash (SIGSEGV) in patch 4",
                   "artifact_path": "/art/crashes/c1.json",
                   "txt_path": "/art/crashes/c1.txt"}),
            "xcloom tunnel wait: crash #5 after 0.0 s: crash (SIGSEGV) in patch 4\n  file : /art/crashes/c1.json\n  text : /art/crashes/c1.txt\n  next : xcloom tunnel wait --room-id rm_9 --for crash --since-seq 5",
        ),
    ];
    for (event, want) in table {
        assert_eq!(render_wait_event_line(&event), want, "{event}");
    }
}

#[test]
fn wait_hint_names_the_room() {
    assert_eq!(
        wait_hint_command("rm_abc"),
        "xcloom tunnel wait --room-id rm_abc --for paired --json"
    );
    assert_eq!(
        render_live_room_lines("rm_abc"),
        "room_id   : rm_abc\nwait      : xcloom tunnel wait --room-id rm_abc --for paired --json\nfeedback  : xcloom tunnel wait --room-id rm_abc --for feedback --json\n"
    );
    assert_eq!(render_live_room_lines(""), "");
}
