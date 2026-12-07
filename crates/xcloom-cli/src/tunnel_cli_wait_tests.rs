use super::*;
use crate::preview_live::artifacts::events::append_artifact_event;
use crate::preview_live::artifacts::ReceivedDeviceArtifactEvent;
use clap::{CommandFactory, FromArgMatches, Parser};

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
fn mcp_options_parse_like_the_cli() {
    let o: TunnelWaitOptions = serde_json::from_value(json!({
        "action": "wait", "room_id": "rm_1", "for": "pin, trace", "since_seq": 4, "timeout": 9
    }))
    .unwrap();
    assert_eq!(o.for_events, [WaitFor::Pin, WaitFor::Trace]);
    assert_eq!((o.since_seq, o.timeout_secs), (Some(4), 9));
    let o: TunnelWaitOptions =
        serde_json::from_value(json!({"for": ["feedback", "paired"]})).unwrap();
    assert_eq!(o.for_events, [WaitFor::Feedback, WaitFor::Paired]);
    let o: TunnelWaitOptions = serde_json::from_value(json!({"for": "crash"})).unwrap();
    assert_eq!(o.for_events, [WaitFor::Crash]);
    let o: TunnelWaitOptions = serde_json::from_value(json!({})).unwrap();
    assert!(o.for_events.is_empty());
    assert_eq!(o.timeout_secs, DEFAULT_STATUS_WAIT_TIMEOUT_SECS);
    let err = serde_json::from_value::<TunnelWaitOptions>(json!({"for": "pin,later"})).unwrap_err();
    assert!(
        err.to_string().contains("unknown wait event 'later'"),
        "{err}"
    );
}

#[test]
fn artifacts_dir_comes_from_flag_then_room_state_then_an_existing_working_dir() {
    let flag = Path::new("/flag/a");
    let room = Path::new("/room/a");
    let cwd = Path::new("/cwd/.xcloom/preview-artifacts");
    assert_eq!(
        resolve_artifacts_dir(Some(flag), Some(room), cwd, true),
        Ok((flag.to_path_buf(), ArtifactsDirSource::Flag))
    );
    assert_eq!(
        resolve_artifacts_dir(None, Some(room), cwd, true),
        Ok((room.to_path_buf(), ArtifactsDirSource::RoomState))
    );
    assert_eq!(
        resolve_artifacts_dir(None, None, cwd, true),
        Ok((cwd.to_path_buf(), ArtifactsDirSource::WorkingDir))
    );
    let err = resolve_artifacts_dir(None, None, cwd, false).unwrap_err();
    assert!(
        err.contains("--artifacts-dir") && err.contains("/cwd/.xcloom"),
        "{err}"
    );
}

fn fast_poll(timeout: Option<Duration>) -> StatusWaitPolling {
    StatusWaitPolling {
        initial: Duration::from_millis(5),
        max: Duration::from_millis(20),
        timeout_override: timeout,
    }
}

/// Counts checks; finishes on check `done_at` (never when 0), sending a wake-up on check `wake_at`.
struct Counting {
    checks: u32,
    done_at: u32,
    wake_at: u32,
    tx: Option<tokio::sync::mpsc::UnboundedSender<()>>,
}

impl Counting {
    fn new(done_at: u32) -> Self {
        Self {
            checks: 0,
            done_at,
            wake_at: 0,
            tx: None,
        }
    }
}

impl WaitCheck for Counting {
    async fn check(&mut self) -> Result<Option<Value>> {
        self.checks += 1;
        if self.checks == self.wake_at
            && let Some(tx) = &self.tx
        {
            tx.send(()).unwrap();
        }
        Ok((self.checks == self.done_at).then(|| json!({"checks": self.checks})))
    }
}

fn labels() -> WaitLabels<'static> {
    WaitLabels {
        command: "tunnel wait",
        condition: "a Circle & Pin note".to_string(),
    }
}

#[tokio::test]
async fn wait_core_times_out_with_the_structured_code() {
    let mut counting = Counting::new(0);
    let err = wait_until(
        300,
        fast_poll(Some(Duration::from_millis(40))),
        labels(),
        &mut counting,
        None,
        std::future::pending::<()>(),
    )
    .await
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "timeout");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("XCLOOM-TUNNEL-WAIT-TIMEOUT") && msg.contains("a Circle & Pin note"),
        "{msg}"
    );
    assert!(
        counting.checks >= 2,
        "checked only {} times",
        counting.checks
    );
}

#[tokio::test]
async fn wait_core_ends_interrupted_on_shutdown() {
    let err = wait_until(
        0,
        fast_poll(None),
        labels(),
        &mut Counting::new(0),
        None,
        std::future::ready(()),
    )
    .await
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "interrupted");
    assert!(
        format!("{err:#}").contains("xcloom tunnel wait canceled"),
        "{err:#}"
    );
}

#[tokio::test]
async fn a_wake_up_ends_the_sleep_at_once() {
    // An hour-long poll interval: only the wake-up can bring the second check.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let poll = StatusWaitPolling {
        initial: Duration::from_secs(3600),
        max: Duration::from_secs(3600),
        timeout_override: None,
    };
    let mut counting = Counting {
        checks: 0,
        done_at: 2,
        wake_at: 1,
        tx: Some(tx),
    };
    let waited = tokio::time::timeout(
        Duration::from_secs(10),
        wait_until(
            0,
            poll,
            labels(),
            &mut counting,
            Some(rx),
            std::future::pending::<()>(),
        ),
    )
    .await
    .expect("the wake-up must end the hour-long sleep")
    .unwrap();
    assert_eq!(waited["checks"], json!(2));
}

fn pin(seq: u64, id: &str, dir: &Path) -> ReceivedDeviceArtifactEvent {
    ReceivedDeviceArtifactEvent::VoicePin {
        seq,
        pin_id: id.to_string(),
        json_path: dir.join(format!("voice-pins/{id}.json")),
        audio_path: None,
        audio_bytes: 0,
        transcript: format!("note {id}"),
        branch_commit: "abc".into(),
        hit_element_id: "xcloom.src:App/ContentView.swift:12:ContentView".into(),
        matched_source_file: None,
        matched_source_line: None,
        matched_view_type: None,
        agent_session_id: None,
        screenshot_path: None,
        hit_label: None,
    }
}

#[tokio::test]
async fn wait_without_since_seq_never_returns_an_event_saved_before_it_started() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("artifacts");
    std::fs::create_dir_all(&dir).unwrap();
    append_artifact_event(&dir, &pin(1, "old_a", &dir)).unwrap();
    append_artifact_event(&dir, &pin(2, "old_b", &dir)).unwrap();
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let mut opts = TunnelWaitOptions {
        for_events: vec![WaitFor::Feedback],
        artifacts_dir: Some(dir.clone()),
        poll: fast_poll(Some(Duration::from_millis(60))),
        ..TunnelWaitOptions::default()
    };
    let err = execute_tunnel_wait(&opts, &paths, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "timeout", "{err:#}");

    // With `--since-seq 1` the second old event is the next one.
    opts.since_seq = Some(1);
    let v = execute_tunnel_wait(&opts, &paths, std::future::pending())
        .await
        .unwrap();
    assert_eq!(
        (v["event"].clone(), v["seq"].clone()),
        (json!("pin"), json!(2))
    );
    assert_eq!(v["id"], json!("old_b"));
    assert_eq!(v["source_tag"], json!("App/ContentView.swift:12"));
    assert_eq!(v["artifacts_dir"], json!(dir));
}

#[tokio::test]
async fn wait_needs_an_artifacts_dir_for_feedback_but_not_for_paired() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let cwd_candidate = std::env::current_dir()
        .unwrap()
        .join(".xcloom/preview-artifacts");
    assert!(!cwd_candidate.exists(), "test precondition");
    let opts = TunnelWaitOptions {
        for_events: vec![WaitFor::Pin],
        ..TunnelWaitOptions::default()
    };
    let err = execute_tunnel_wait(&opts, &paths, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "invalid_arguments");
    assert!(format!("{err:#}").contains("--artifacts-dir"), "{err:#}");

    // A bad combination is a usage error (exit 2) before anything is read or polled.
    let err = execute_tunnel_wait(
        &TunnelWaitOptions {
            for_events: vec![WaitFor::Ack],
            ..TunnelWaitOptions::default()
        },
        &paths,
        std::future::pending(),
    )
    .await
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "usage_error");
    assert_eq!(crate::output::error_exit_code(&err), 2);
}

#[tokio::test]
async fn a_missing_artifacts_dir_from_the_flag_is_waited_for() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("later/artifacts");
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let mut opts = TunnelWaitOptions {
        for_events: vec![WaitFor::Trace, WaitFor::Pin],
        artifacts_dir: Some(dir.clone()),
        poll: fast_poll(Some(Duration::from_millis(60))),
        ..TunnelWaitOptions::default()
    };
    // The directory does not exist: the wait keeps waiting instead of failing on it.
    let err = execute_tunnel_wait(&opts, &paths, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "timeout", "{err:#}");
    assert!(!dir.exists());

    // It shows up later with the first event.
    opts.since_seq = Some(0);
    opts.poll = fast_poll(Some(Duration::from_secs(20)));
    let waiter = tokio::spawn({
        let paths = paths.clone();
        async move { execute_tunnel_wait(&opts, &paths, std::future::pending()).await }
    });
    std::fs::create_dir_all(&dir).unwrap();
    append_artifact_event(&dir, &pin(9, "fresh", &dir)).unwrap();
    let v = waiter.await.unwrap().unwrap();
    assert_eq!(
        (v["seq"].clone(), v["tunnel_seq"].clone()),
        (json!(1), json!(9))
    );
}

#[test]
fn status_events_carry_the_status_object_and_no_secrets() {
    let status = json!({
        "ok": true, "paired": true, "device_fingerprint": "AB12 CD34 EF56 7890",
        "room": {"room_id": "rm_9", "device_cursor_seq": 5}
    });
    let v = status_event_json(&status, None, Some("rm_x"), 42);
    assert_eq!(v["event"], json!("paired"));
    assert_eq!(v["room_id"], json!("rm_9"));
    assert_eq!(v["status"], status);
    let v = status_event_json(&status, Some(5), None, 1);
    assert_eq!(
        (
            v["event"].clone(),
            v["wait_seq"].clone(),
            v["device_cursor_seq"].clone()
        ),
        (json!("ack"), json!(5), json!(5))
    );
    let line = render_wait_event_line(&v);
    assert!(line.contains("device reached seq 5 in room rm_9"), "{line}");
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

/// A relay that answers every request with `status` (or, for `None`, closes the connection
/// without answering) and reports each request on the returned channel.
async fn fixed_status_relay(
    status: Option<&'static str>,
) -> (
    String,
    std::sync::Arc<std::sync::atomic::AtomicU32>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            if let Some(status) = status {
                let reply =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = sock.write_all(reply.as_bytes()).await;
            }
            drop(sock);
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = tx.send(());
        }
    });
    (url, hits, rx)
}

fn room_wait_opts(relay_url: &str, dir: &Path, for_events: Vec<WaitFor>) -> TunnelWaitOptions {
    TunnelWaitOptions {
        for_events,
        relay_url: Some(relay_url.to_string()),
        room_id: Some("rm_0123456789abcdef01234567".into()),
        room_token: Some("rtk_test".into()),
        artifacts_dir: Some(dir.to_path_buf()),
        since_seq: Some(0),
        poll: fast_poll(Some(Duration::from_secs(20))),
        ..TunnelWaitOptions::default()
    }
}

/// `--for paired,pin` keeps waiting through a relay that answers 502 or closes the connection
/// without an answer, and still returns the pin saved meanwhile.
#[tokio::test]
async fn a_relay_hiccup_does_not_end_a_mixed_wait() {
    for (label, status) in [("no answer", None), ("502", Some("502 Bad Gateway"))] {
        let (relay, hits, mut seen) = fixed_status_relay(status).await;
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("artifacts");
        std::fs::create_dir_all(&dir).unwrap();
        let paths = TunnelStatePaths::under(&td.path().join("state"));
        let opts = room_wait_opts(&relay, &dir, vec![WaitFor::Paired, WaitFor::Pin]);
        let mut waiter = tokio::spawn({
            let paths = paths.clone();
            async move { execute_tunnel_wait(&opts, &paths, std::future::pending()).await }
        });
        // The relay fails three checks before the pin arrives. A wait that ends on a relay
        // failure is caught here instead of leaving the test waiting for checks that never come.
        for _ in 0..3 {
            tokio::select! {
                ended = &mut waiter => panic!(
                    "{label}: the wait ended on a relay failure: {:?}",
                    ended.unwrap().map_err(|e| format!("{e:#}"))
                ),
                got = seen.recv() => got.unwrap(),
            }
        }
        append_artifact_event(&dir, &pin(4, "after_hiccup", &dir)).unwrap();
        let v = waiter
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("{label}: {e:#}"));
        assert_eq!(
            (v["event"].clone(), v["id"].clone()),
            (json!("pin"), json!("after_hiccup")),
            "{label}"
        );
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "{label}"
        );
    }
}

/// A refusal that waiting cannot fix (404: the room is gone) ends the wait at once, and the error
/// says which `--since-seq` resumes it without missing an event.
#[tokio::test]
async fn a_permanent_relay_refusal_ends_the_wait_with_a_resume_hint() {
    let (gone, _, _seen) = fixed_status_relay(Some("404 Not Found")).await;
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("artifacts");
    std::fs::create_dir_all(&dir).unwrap();
    append_artifact_event(&dir, &pin(1, "old", &dir)).unwrap();
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let mut opts = room_wait_opts(&gone, &dir, vec![WaitFor::Any]);
    opts.since_seq = None;
    let err = execute_tunnel_wait(&opts, &paths, std::future::pending())
        .await
        .unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("HTTP 404"), "{text}");
    assert!(text.contains("pass --since-seq 1"), "{text}");

    // The timeout keeps its code and leads with it; the hint follows.
    let mut opts = TunnelWaitOptions {
        for_events: vec![WaitFor::Feedback],
        artifacts_dir: Some(dir.clone()),
        poll: fast_poll(Some(Duration::from_millis(30))),
        ..TunnelWaitOptions::default()
    };
    opts.since_seq = Some(1);
    let err = execute_tunnel_wait(&opts, &paths, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "timeout");
    let text = format!("{err:#}");
    assert!(
        text.starts_with("XCLOOM-TUNNEL-WAIT-TIMEOUT") && text.ends_with("pass --since-seq 1"),
        "{text}"
    );
}

#[test]
fn only_unanswered_5xx_408_and_429_are_transient() {
    for (status, transient) in [
        (None, true),
        (Some(500), true),
        (Some(502), true),
        (Some(503), true),
        (Some(408), true),
        (Some(429), true),
        (Some(400), false),
        (Some(401), false),
        (Some(403), false),
        (Some(404), false),
        (Some(410), false),
    ] {
        assert_eq!(
            RelayRequestFailed::is_transient(status),
            transient,
            "{status:?}"
        );
    }
}

/// `--for paired` with no room anywhere fails before it prints "waiting for ... in room (none)".
#[test]
fn waiting_for_pairing_without_a_room_fails_before_it_starts() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let _env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_ROOM_ID",
        "VELOX_ROOM_ID",
        "XCLOOM_ROOM_TOKEN",
        "VELOX_ROOM_TOKEN",
        "XCLOOM_TUNNEL_URL",
        "VELOX_TUNNEL_URL",
    ]);
    for for_events in [vec![WaitFor::Paired], vec![WaitFor::Any]] {
        let opts = TunnelWaitOptions {
            for_events,
            artifacts_dir: Some(td.path().join("artifacts")),
            ..TunnelWaitOptions::default()
        };
        let Err(err) = prepare_tunnel_wait(&opts, &paths) else {
            panic!("prepared a wait with no room");
        };
        assert_eq!(
            crate::output::error_code(&err),
            "invalid_arguments",
            "{err:#}"
        );
        assert!(format!("{err:#}").contains("--room-id"), "{err:#}");
    }
}

/// The room token goes to the relay URL: plain `http://` to another host, or no scheme, fails as
/// `invalid_arguments` before the wait starts, from the flag or from `XCLOOM_TUNNEL_URL`, for
/// status and artifact waits alike. `https://` anywhere and `http://` to loopback are accepted.
#[test]
fn a_relay_url_that_would_leak_the_room_token_fails_before_the_wait_starts() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let dir = td.path().join("artifacts");
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_ROOM_ID",
        "VELOX_ROOM_ID",
        "XCLOOM_ROOM_TOKEN",
        "VELOX_ROOM_TOKEN",
        "XCLOOM_TUNNEL_URL",
        "VELOX_TUNNEL_URL",
    ]);
    let opts = |relay: &str, for_events: Vec<WaitFor>| TunnelWaitOptions {
        since_seq: None,
        ..room_wait_opts(relay, &dir, for_events)
    };
    let refused = |opts: &TunnelWaitOptions, source: &str| {
        let Err(err) = prepare_tunnel_wait(opts, &paths) else {
            panic!("prepared a wait with relay {:?}", opts.relay_url);
        };
        assert_eq!(
            crate::output::error_code(&err),
            "invalid_arguments",
            "{err:#}"
        );
        let msg = format!("{err:#}");
        assert!(
            msg.starts_with(&format!("xcloom tunnel wait: {source}: ")),
            "{msg}"
        );
        assert!(msg.contains("https://"), "{msg}");
    };
    for bad in [
        "http://relay.example.com",
        "relay.example.com",
        "ftp://relay.example.com",
    ] {
        for for_events in [vec![WaitFor::Paired], vec![WaitFor::Feedback]] {
            refused(&opts(bad, for_events), "--relay-url");
        }
    }
    for good in [
        "https://relay.example.com/",
        "http://127.0.0.1:8787",
        "http://localhost:8787",
    ] {
        assert!(
            prepare_tunnel_wait(&opts(good, vec![WaitFor::Paired]), &paths).is_ok(),
            "{good}"
        );
    }

    env.set("XCLOOM_TUNNEL_URL", "http://relay.example.com");
    let mut from_env = opts("unused", vec![WaitFor::Paired]);
    from_env.relay_url = None;
    refused(&from_env, "XCLOOM_TUNNEL_URL");
    env.remove("XCLOOM_TUNNEL_URL");

    // The relay saved with the room is checked the same way: an edited room state file fails
    // before the wait starts, for the device-facing URL and for the host's own relay URL.
    let mut from_state = opts("unused", vec![WaitFor::Paired]);
    from_state.relay_url = None;
    from_state.room_token = None;
    for (relay, host_relay, source) in [
        ("http://relay.example.com", None, "room state relay_url"),
        (
            "https://relay.example.com",
            Some("http://relay.example.com"),
            "room state host relay",
        ),
    ] {
        let state = json!({
            "relay_url": relay,
            "host_relay_url": host_relay,
            "room_id": "rm_0123456789abcdef01234567",
            "room_token": "rtk_test",
            "host_pubkey_x963_b64": "",
            "host_secret_hex": "",
        });
        std::fs::create_dir_all(paths.active_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.active_file, state.to_string()).unwrap();
        refused(&from_state, source);
    }
    let good = json!({
        "relay_url": "https://relay.example.com",
        "room_id": "rm_0123456789abcdef01234567",
        "room_token": "rtk_test",
        "host_pubkey_x963_b64": "",
        "host_secret_hex": "",
    });
    std::fs::write(&paths.active_file, good.to_string()).unwrap();
    assert!(prepare_tunnel_wait(&from_state, &paths).is_ok());
}

/// A relay nobody listens on: the error keeps the request error's chain ("tcp connect error:
/// Connection refused"), so it counts as no answer and `xcloom explain` still names the cause.
#[tokio::test]
async fn an_unreachable_relay_keeps_the_connection_refused_chain() {
    let url = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(&td.path().join("state"));
    let opts = TunnelStatusOptions {
        relay_url: Some(url.clone()),
        ..TunnelStatusOptions::default()
    };
    let err = crate::tunnel_cli::execute_tunnel_status_once(&opts, &paths, false)
        .await
        .unwrap_err();
    let failure = err
        .downcast_ref::<RelayRequestFailed>()
        .expect("typed relay failure");
    assert_eq!(failure.status, None);
    let text = format!("{err:#}");
    assert!(
        text.starts_with(&format!("GET {url}/v1/edge/health: ")),
        "{text}"
    );
    assert!(
        text.to_ascii_lowercase().contains("connection refused"),
        "{text}"
    );
    let report = xcloom_core::explain::explain_error_text(&text, None);
    assert!(
        report
            .diagnoses
            .iter()
            .any(|d| d.id == "ServerConnectionRefused"),
        "{text}: {:?}",
        report.diagnoses
    );
}
