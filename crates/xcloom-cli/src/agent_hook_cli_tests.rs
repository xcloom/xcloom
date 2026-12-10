use super::*;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xcloom_core::diagnostics::CompilerDiagnostic;

const EDITED: &str = "App/ContentView.swift";

fn event(file: &str, cwd: &Path) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "session_id": "s",
        "hook_event_name": "PostToolUse",
        "cwd": cwd,
        "tool_name": "Edit",
        "tool_input": { "file_path": file, "old_string": "a", "new_string": "b" },
        "tool_response": { "success": true }
    }))
    .unwrap()
}

/// A project with `App/ContentView.swift` and `App/Model.swift`; with `port`, a hot-reload
/// session whose app agent listens there.
fn project(port: Option<u16>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("App")).unwrap();
    std::fs::write(dir.path().join(EDITED), "struct ContentView {}\n").unwrap();
    std::fs::write(dir.path().join("App/Model.swift"), "struct Model {}\n").unwrap();
    std::fs::write(dir.path().join("README.md"), "x\n").unwrap();
    if let Some(port) = port {
        std::fs::create_dir_all(dir.path().join(".xcloom")).unwrap();
        std::fs::write(
            dir.path().join(".xcloom/hot-session.json"),
            json!({"scheme": "App", "platform": "ios-simulator", "hot_port": port}).to_string(),
        )
        .unwrap();
    }
    dir
}

/// A loopback listener standing in for the running app's hot agent.
fn running_app() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

/// Tunnel room state with no rooms saved (a directory that does not exist).
fn no_rooms() -> TunnelStatePaths {
    TunnelStatePaths::under(Path::new("/nonexistent/xcloom-agent-hook-tests"))
}

/// A port nothing listens on (bound, then released).
fn dead_port() -> u16 {
    running_app().1
}

fn resp() -> HotReloadResponse {
    HotReloadResponse {
        requires_full_rebuild: false,
        ok: true,
        ms: 0.0,
        screenshot_path: None,
        visible_text: Vec::new(),
        diagnostics: Vec::new(),
        fallback_rebuilt: false,
        skipped: false,
        reason: None,
        reloaded: None,
        rebound_swift: None,
        rebound_objc: None,
        rebound_symbols: None,
        dylib_path: None,
        module_name: None,
        compiled_files: Vec::new(),
        install_mode: None,
    }
}

fn error_at(file: &str, line: u32, message: &str) -> CompilerDiagnostic {
    CompilerDiagnostic {
        severity: "error".into(),
        file: Some(file.to_string()),
        line: Some(line),
        column: Some(5),
        message: message.to_string(),
        snippet: None,
    }
}

/// Runs the hook on an edit of `EDITED` in `dir` with a fake reload returning `result`.
fn hook(dir: &Path, result: Result<HotReloadResponse, String>) -> Option<Value> {
    let out = run_with(
        Some(&event(&dir.join(EDITED).to_string_lossy(), dir)),
        Some(dir),
        &no_rooms(),
        Duration::from_secs(5),
        move |_, _| result,
    )?;
    assert!(out.is_ascii(), "{out}");
    assert!(!out.contains('\n'), "one JSON line: {out}");
    Some(serde_json::from_str(&out).unwrap())
}

fn context_of(v: &Value) -> &str {
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    assert!(v.get("decision").is_none(), "{v}");
    v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
}

/// Every edit the hook must ignore returns nothing to print and never starts a reload.
#[test]
fn ignored_edits_print_nothing_and_never_reload() {
    let (_app, live) = running_app();
    let with_app = project(Some(live));
    let no_session = project(None);
    let app_gone = project(Some(dead_port()));
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("Other.swift"), "\n").unwrap();
    let abs = |d: &tempfile::TempDir, f: &str| d.path().join(f).to_string_lossy().into_owned();

    let cases: Vec<(&str, Option<Vec<u8>>, &Path)> = vec![
        ("no stdin", None, with_app.path()),
        ("not json", Some(b"not json".to_vec()), with_app.path()),
        (
            "truncated json",
            Some(
                format!(
                    "{{\"tool_input\":{{\"file_path\":\"{}\"",
                    abs(&with_app, EDITED)
                )
                .into_bytes(),
            ),
            with_app.path(),
        ),
        (
            "no file",
            Some(br#"{"tool_input":{}}"#.to_vec()),
            with_app.path(),
        ),
        (
            "non-swift",
            Some(event(&abs(&with_app, "README.md"), with_app.path())),
            with_app.path(),
        ),
        (
            "missing file",
            Some(event(&abs(&with_app, "App/Gone.swift"), with_app.path())),
            with_app.path(),
        ),
        (
            "outside the project",
            Some(event(&abs(&outside, "Other.swift"), with_app.path())),
            with_app.path(),
        ),
        (
            "no session",
            Some(event(&abs(&no_session, EDITED), no_session.path())),
            no_session.path(),
        ),
        (
            "no running app",
            Some(event(&abs(&app_gone, EDITED), app_gone.path())),
            app_gone.path(),
        ),
    ];
    for (name, stdin, project_dir) in cases {
        let called = Arc::new(AtomicBool::new(false));
        let flag = called.clone();
        let out = run_with(
            stdin.as_deref(),
            Some(project_dir),
            &no_rooms(),
            Duration::from_secs(5),
            move |_, _| {
                flag.store(true, Ordering::SeqCst);
                Ok(resp())
            },
        );
        assert_eq!(out, None, "{name}");
        assert!(!called.load(Ordering::SeqCst), "{name}: reload started");
    }
    // The gate itself accepts the live-session edit, so the cases above fail for their reason.
    assert!(hook_target(
        &event(&abs(&with_app, EDITED), with_app.path()),
        None,
        &no_rooms()
    )
    .is_some());
}

/// A Swift edit with no hot-reload session writes nothing into the project.
#[test]
fn edit_without_a_session_leaves_the_project_untouched() {
    let dir = project(None);
    let list = || {
        let mut v: Vec<_> = walkdir_names(dir.path());
        v.sort();
        v
    };
    let before = list();
    assert_eq!(
        hook_target(&event(EDITED, dir.path()), Some(dir.path()), &no_rooms()),
        None
    );
    assert_eq!(list(), before);
}

fn walkdir_names(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            if e.path().is_dir() {
                stack.push(e.path());
            }
            out.push(e.path());
        }
    }
    out
}

#[test]
fn a_patched_edit_is_one_line_for_the_agent() {
    let (_app, port) = running_app();
    let dir = project(Some(port));
    let v = hook(
        dir.path(),
        Ok(HotReloadResponse {
            ms: 412.3,
            reloaded: Some(true),
            rebound_symbols: Some(3),
            ..resp()
        }),
    )
    .unwrap();
    assert_eq!(
        context_of(&v),
        "xcloom hot: patched App/ContentView.swift in 0.4s"
    );
}

#[test]
fn a_layout_change_names_the_file_and_one_next_command() {
    let (_app, port) = running_app();
    let dir = project(Some(port));
    let v = hook(
        dir.path(),
        Ok(HotReloadResponse {
            requires_full_rebuild: true,
            reloaded: Some(false),
            reason: Some(
                "stored property layout changed in 'App/ContentView.swift' (target 'App')".into(),
            ),
            ..resp()
        }),
    )
    .unwrap();
    assert_eq!(
        context_of(&v),
        "xcloom hot: App/ContentView.swift was not hot-patched (stored property layout changed in \
         'App/ContentView.swift' (target 'App')); the running app still has the old code.\n\
         next (rebuilds and relaunches): xcloom hot --reload --file App/ContentView.swift"
    );
}

/// The first error in the edited file comes first even when the compiler listed another file
/// first; the rest are a count; the result is fed back to the model as a block.
#[test]
fn a_compile_error_is_fed_back_with_the_first_error_and_a_count() {
    let (_app, port) = running_app();
    let dir = project(Some(port));
    let edited = dir.path().join(EDITED).to_string_lossy().into_owned();
    let other = dir
        .path()
        .join("App/Model.swift")
        .to_string_lossy()
        .into_owned();
    let mut diagnostics = vec![
        error_at(&other, 3, "type 'Model' has no member 'x'"),
        error_at(&edited, 12, "cannot find 'foo' in scope"),
        error_at(&edited, 20, "expected '}' in struct"),
    ];
    diagnostics.push(CompilerDiagnostic {
        severity: "warning".into(),
        ..error_at(&edited, 1, "unused variable")
    });
    let v = hook(
        dir.path(),
        Ok(HotReloadResponse {
            reloaded: Some(false),
            reason: Some("swiftc failed".into()),
            diagnostics,
            ..resp()
        }),
    )
    .unwrap();
    assert_eq!(v["decision"], "block");
    assert!(v.get("hookSpecificOutput").is_none());
    assert_eq!(
        v["reason"],
        "xcloom hot: App/ContentView.swift:12: error: cannot find 'foo' in scope (+2 more errors)\n\
         next: fix the error (the hook patches again on the next edit); to list every error: \
         xcloom hot --reload --file App/ContentView.swift"
    );
}

#[test]
fn a_single_compile_error_in_another_file_points_there() {
    let (_app, port) = running_app();
    let dir = project(Some(port));
    let other = dir
        .path()
        .join("App/Model.swift")
        .to_string_lossy()
        .into_owned();
    let v = hook(
        dir.path(),
        Ok(HotReloadResponse {
            reloaded: Some(false),
            diagnostics: vec![error_at(&other, 3, "type 'Model' has no member 'x'")],
            ..resp()
        }),
    )
    .unwrap();
    let reason = v["reason"].as_str().unwrap();
    assert!(
        reason.starts_with(
            "xcloom hot: App/Model.swift:3: error: type 'Model' has no member 'x'\nnext: "
        ),
        "{reason}"
    );
}

#[test]
fn other_failures_reach_the_agent_and_a_vanished_app_stays_silent() {
    let (_app, port) = running_app();
    let dir = project(Some(port));
    let v = hook(dir.path(), Err("XCLOOM-DIRECT-SIGNING: no identity".into())).unwrap();
    assert_eq!(
        context_of(&v),
        "xcloom hot: could not patch App/ContentView.swift: XCLOOM-DIRECT-SIGNING: no identity\n\
         next: xcloom hot --reload --file App/ContentView.swift"
    );
    let not_hot_ready = HotReloadResponse {
        reloaded: Some(false),
        reason: Some("target 'App' was not built with hot-reload dynamic dispatch flags".into()),
        ..resp()
    };
    assert!(
        context_of(&hook(dir.path(), Ok(not_hot_ready)).unwrap()).starts_with(
            "xcloom hot: could not patch App/ContentView.swift: target 'App' was not built"
        )
    );

    let gone = HotReloadResponse {
        reloaded: Some(false),
        reason: Some(
            "hot-patch compiled, but XCLoomHotAgent on 127.0.0.1:8790 did not confirm reload: \
             connecting to XCLoomHotAgent at 127.0.0.1:8790: Connection refused"
                .into(),
        ),
        ..resp()
    };
    assert_eq!(hook(dir.path(), Ok(gone)), None);
    let skipped = HotReloadResponse {
        skipped: true,
        reason: Some("no modified Swift files since last build".into()),
        ..resp()
    };
    assert_eq!(hook(dir.path(), Ok(skipped)), None);
}

/// A reload that never returns is reported once the ceiling passes; the hook does not wait for it.
#[test]
fn a_hung_reload_is_cut_off_at_the_ceiling() {
    let (_app, port) = running_app();
    let dir = project(Some(port));
    let (release, wait) = mpsc::channel::<()>();
    let (input, root) = (event(EDITED, dir.path()), dir.path().to_path_buf());
    // The reload returns only once `release` is dropped, after `run_with` has returned: a hook
    // that waited for it would never finish.
    let out = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "the hook waiting for a hung reload",
        move || {
            run_with(
                Some(&input),
                Some(&root),
                &no_rooms(),
                Duration::from_millis(50),
                move |_, _| {
                    let _ = wait.recv();
                    Ok(resp())
                },
            )
        },
    )
    .unwrap();
    drop(release);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        context_of(&v),
        "xcloom hot: patching App/ContentView.swift did not finish within 1s; the running app may \
         still have the old code.\nnext: xcloom hot --reload --file App/ContentView.swift"
    );
    assert_eq!(HOOK_CEILING, Duration::from_secs(20));
}

/// When Claude Code's working directory is not the project root, the next command names the
/// project (quoted for the shell).
#[test]
fn next_command_names_the_project_when_cwd_is_elsewhere() {
    let (_app, port) = running_app();
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("My App");
    std::fs::create_dir_all(&root).unwrap();
    let dir = project(Some(port));
    for entry in ["App", ".xcloom"] {
        std::fs::rename(dir.path().join(entry), root.join(entry)).unwrap();
    }
    let sub = root.join("App");
    let raw = event(&root.join(EDITED).to_string_lossy(), &sub);
    let target = hook_target(&raw, Some(&root), &no_rooms()).unwrap();
    let real_root = std::fs::canonicalize(&root).unwrap();
    assert_eq!(target.file_rel, EDITED);
    assert_eq!(
        next_command(&target),
        format!(
            "xcloom hot --reload --repo '{}' --file App/ContentView.swift",
            real_root.display()
        )
    );
    // From the project root itself, no `--repo`.
    let target = hook_target(&event(EDITED, &root), Some(&root), &no_rooms()).unwrap();
    assert_eq!(
        next_command(&target),
        "xcloom hot --reload --file App/ContentView.swift"
    );
}

#[test]
fn messages_are_one_clean_ascii_line() {
    assert_eq!(
        clean("\u{1b}[1;31merror:\u{1b}[0m bad\tthing\u{7}\nsecond line"),
        "error: bad thing"
    );
    let long = "x".repeat(1000);
    let c = clean(&long);
    assert_eq!(c.chars().count(), MAX_MESSAGE_CHARS);
    assert!(c.ends_with("..."));
    let v = json!({"reason": "cannot convert \u{2018}Int\u{2019} \u{1F600}"});
    let s = ascii_json(&v);
    assert!(s.is_ascii(), "{s}");
    assert_eq!(serde_json::from_str::<Value>(&s).unwrap(), v);
}

/// A deep path keeps the `next:` command whole: cut to the message limit it would not run.
#[test]
fn next_command_for_a_deep_path_is_never_cut_short() {
    let deep = format!(
        "{}/Feature View.swift",
        vec!["Sources/Module"; 30].join("/")
    );
    let repo = format!("../{}", vec!["workspace"; 20].join("/"));
    let target = HookTarget {
        root: PathBuf::from("/r"),
        repo: PathBuf::from("/r"),
        file: PathBuf::from("/r").join(&deep),
        file_rel: deep.clone(),
        repo_arg: Some(repo.clone()),
    };
    let out = render(
        &HookReport::NeedsRebuild {
            reason: "stored property layout changed".into(),
        },
        &target,
    )
    .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    let text = context_of(&v);
    let next = text
        .lines()
        .find_map(|l| l.strip_prefix("next (rebuilds and relaunches): "))
        .unwrap();
    assert!(next.len() > MAX_MESSAGE_CHARS, "{next}");
    assert!(!next.ends_with("..."), "{next}");
    assert_eq!(
        shlex::split(next).unwrap(),
        [
            "xcloom",
            "hot",
            "--reload",
            "--repo",
            repo.as_str(),
            "--file",
            deep.as_str()
        ]
    );
}

/// Nested errors each start with `xcloom:`; the agent sees the message once, without them.
#[test]
fn reload_errors_lose_nested_xcloom_prefixes() {
    let err = anyhow::anyhow!("xcloom: no hot session for App")
        .context("xcloom: reading .xcloom/hot-session.json");
    let text = reload_failure_text(&err);
    assert_eq!(
        text,
        "reading .xcloom/hot-session.json: no hot session for App"
    );
    let target = HookTarget {
        root: PathBuf::from("/r"),
        repo: PathBuf::from("/r"),
        file: PathBuf::from("/r/App/ContentView.swift"),
        file_rel: EDITED.to_string(),
        repo_arg: None,
    };
    let out = render(&classify(&Err(text), &target), &target).unwrap();
    assert!(!out.contains("xcloom: xcloom:"), "{out}");
    assert!(!out.contains(": xcloom: "), "{out}");
}

/// A physical-device session in `dir` for tunnel room `room` (none when `None`).
fn device_session(dir: &Path, room: Option<&str>) {
    std::fs::create_dir_all(dir.join(".xcloom")).unwrap();
    let mut v = json!({"scheme": "App", "platform": "ios", "hot_port": 49_000, "updated_unix": 7});
    if let Some(room) = room {
        v["room_id"] = json!(room);
    }
    std::fs::write(dir.join(".xcloom/hot-session.json"), v.to_string()).unwrap();
}

/// Saves state for `room` on relay `relay_url` under a fresh tunnel state directory.
fn saved_room(room: &str, relay_url: &str) -> (tempfile::TempDir, TunnelStatePaths) {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    std::fs::create_dir_all(&paths.rooms_dir).unwrap();
    std::fs::write(
        paths.rooms_dir.join(format!("{room}.json")),
        json!({
            "relay_url": relay_url,
            "room_id": room,
            "room_token": "rtk_test",
            "host_pubkey_x963_b64": "AA==",
            "host_secret_hex": "00",
        })
        .to_string(),
    )
    .unwrap();
    (td, paths)
}

/// A one-request HTTP relay on loopback that answers `status` with `body`.
fn fake_relay(status: &str, body: &'static str) -> String {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let status = status.to_string();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

/// Runs the hook on an edit in `dir`; returns its output and whether the reload ran.
fn hook_with_rooms(dir: &Path, rooms: &TunnelStatePaths) -> (Option<String>, bool) {
    let called = Arc::new(AtomicBool::new(false));
    let flag = called.clone();
    let out = run_with(
        Some(&event(&dir.join(EDITED).to_string_lossy(), dir)),
        Some(dir),
        rooms,
        Duration::from_secs(5),
        move |_, _| {
            flag.store(true, Ordering::SeqCst);
            Ok(HotReloadResponse {
                reloaded: Some(true),
                ..resp()
            })
        },
    );
    (out, called.load(Ordering::SeqCst))
}

/// A device session left behind by an earlier `xcloom dev` (no room, no saved room state, its
/// loopback relay gone, or a relay that no longer has the room) is removed on the first edit,
/// without waiting out the probe timeout and without output; later edits skip the project
/// without any probe. A probe that timed out would answer `DeviceRoom::NotNow` and keep the
/// session, so the removal shows each case was decided by an answer, not by the timeout.
#[test]
fn a_stale_device_session_is_removed_quietly() {
    let dead_relay = format!("http://127.0.0.1:{}", dead_port());
    let gone_relay = fake_relay("404 Not Found", r#"{"code":"edge_room_gone"}"#);
    let (_a, no_saved_room) = (tempfile::tempdir().unwrap(), no_rooms());
    let (_b, dead) = saved_room("rm_dead", &dead_relay);
    let (_c, gone) = saved_room("rm_gone", &gone_relay);
    for (name, room, rooms) in [
        ("no room", None, &no_saved_room),
        ("no saved room", Some("rm_unsaved"), &no_saved_room),
        ("loopback relay stopped", Some("rm_dead"), &dead),
        ("relay says the room is gone", Some("rm_gone"), &gone),
    ] {
        let dir = project(None);
        device_session(dir.path(), room);
        let session = dir.path().join(".xcloom/hot-session.json");
        let (out, reloaded) = hook_with_rooms(dir.path(), rooms);
        assert_eq!(out, None, "{name}");
        assert!(!reloaded, "{name}: reload started");
        assert!(!session.exists(), "{name}: stale session kept");
        // The next edit finds no session at all.
        assert_eq!(hook_with_rooms(dir.path(), rooms), (None, false), "{name}");
    }
}

/// A device session whose room is alive is kept: with a paired device the edit is patched, and
/// without one (or with a relay error) the hook stays quiet and keeps the session for later.
#[test]
fn a_live_device_session_is_kept() {
    let dir = project(None);
    device_session(dir.path(), Some("rm_live"));
    let session = dir.path().join(".xcloom/hot-session.json");
    let (_td, paired) = saved_room("rm_live", &fake_relay("200 OK", r#"{"paired":true}"#));
    let (out, reloaded) = hook_with_rooms(dir.path(), &paired);
    assert!(reloaded && out.is_some(), "{out:?}");
    assert!(session.exists());
    for (status, body) in [("200 OK", r#"{"paired":false}"#), ("502 Bad Gateway", "")] {
        let (_td, rooms) = saved_room("rm_live", &fake_relay(status, body));
        assert_eq!(
            hook_with_rooms(dir.path(), &rooms),
            (None, false),
            "{status}"
        );
        assert!(session.exists(), "{status}");
    }
}

#[test]
fn device_room_reply_table() {
    use DeviceRoom::{Gone, NotNow, Paired};
    for (reply, want) in [
        (Err(true), Gone),
        (Err(false), NotNow),
        (Ok((404, "")), Gone),
        (Ok((410, "")), Gone),
        (Ok((200, r#"{"paired":true}"#)), Paired),
        (Ok((200, r#"{"paired":false}"#)), NotNow),
        (Ok((200, "not json")), NotNow),
        (Ok((401, "")), NotNow),
        (Ok((503, "")), NotNow),
    ] {
        assert_eq!(device_room_from_reply(reply), want, "{reply:?}");
    }
}

/// Unread device feedback rides on the hook's output: added to a reload report's context (a
/// blocking report keeps its reason), or alone under the event that ran.
#[test]
fn feedback_is_merged_into_the_hook_output() {
    assert_eq!(merge_feedback(None, "UserPromptSubmit", None), None);
    let alone = merge_feedback(None, "UserPromptSubmit", Some("new pin".into())).unwrap();
    let v: Value = serde_json::from_str(&alone).unwrap();
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit");
    assert_eq!(v["hookSpecificOutput"]["additionalContext"], "new pin");

    let patched = r#"{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"xcloom hot: patched A.swift in 0.4s"}}"#;
    let merged =
        merge_feedback(Some(patched.into()), "PostToolUse", Some("new pin".into())).unwrap();
    let v: Value = serde_json::from_str(&merged).unwrap();
    assert_eq!(
        v["hookSpecificOutput"]["additionalContext"],
        "xcloom hot: patched A.swift in 0.4s\n\nnew pin"
    );
    assert_eq!(
        merge_feedback(Some(patched.into()), "PostToolUse", None).as_deref(),
        Some(patched)
    );

    let block = r#"{"decision":"block","reason":"xcloom hot: A.swift:3: error: x"}"#;
    let v: Value = serde_json::from_str(
        &merge_feedback(Some(block.into()), "PostToolUse", Some("pin".into())).unwrap(),
    )
    .unwrap();
    assert_eq!(v["decision"], "block");
    assert_eq!(v["reason"], "xcloom hot: A.swift:3: error: x");
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    assert_eq!(v["hookSpecificOutput"]["additionalContext"], "pin");
}

#[test]
fn the_event_and_the_project_roots_come_from_the_hook_input() {
    let td = tempfile::tempdir().unwrap();
    let cwd = td.path().join("app");
    std::fs::create_dir_all(&cwd).unwrap();
    let raw =
        serde_json::to_vec(&json!({"hook_event_name": "UserPromptSubmit", "cwd": cwd})).unwrap();
    assert_eq!(hook_event_name(&raw).as_deref(), Some("UserPromptSubmit"));
    assert_eq!(hook_event_name(b"{}"), None);
    assert_eq!(hook_event_name(b"not json"), None);
    let canon = std::fs::canonicalize(&cwd).unwrap();
    assert_eq!(
        feedback_roots(Some(&raw), Some(&cwd)),
        vec![canon.clone()],
        "no repeats"
    );
    let other = std::fs::canonicalize(td.path()).unwrap();
    assert_eq!(
        feedback_roots(Some(&raw), Some(td.path())),
        vec![other, canon]
    );
    assert!(feedback_roots(None, None).is_empty());
}
