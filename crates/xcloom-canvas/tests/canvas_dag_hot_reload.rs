use std::fs;
use std::process::Command;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::time::Instant;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use xcloom_canvas::{
    compile_hot_patch, default_hot_agent_cache_dir, ensure_hot_agent_dylib,
    hot_agent_injection_env_with_token, hot_reload_host_flags, register_hot_agent_token,
    unregister_hot_agent_token,
};
use xcloom_canvas::{
    try_compile_hot_patch, validate_extra_swift_flags, BranchAxis, CanvasWorkspace,
    HotPatchCompileRequest,
};

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
struct SharedMacHotFixture {
    agent_dylib: std::path::PathBuf,
    untouched_host_bin: std::path::PathBuf,
    live_swap_dylib: std::path::PathBuf,
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn shared_mac_hot_fixture() -> &'static SharedMacHotFixture {
    use sha2::{Digest, Sha256};
    use std::sync::OnceLock;
    use xcloom_core::config::ApplePlatform;

    static FIXTURE: OnceLock<SharedMacHotFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let agent_dylib = ensure_hot_agent_dylib(
            ApplePlatform::MacOs,
            std::env::consts::ARCH,
            None,
        )
        .expect("ensure_hot_agent_dylib macOS");
        let sig_rep = xcloom_sign::verify_signature_pure(&agent_dylib)
            .expect("verify ad-hoc signature on libXCLoomHotAgent.dylib");
        assert!(sig_rep.valid && sig_rep.adhoc);

        // Clean untouched offscreen AppKit host binary: ZERO references to XCLoomHotAgent or dlopen!
        const UNTOUCHED_HOST_GREETER: &str = r#"import Foundation

struct Greeter {
    func banner() -> String {
        return "v1-initial-struct"
    }
}

@objc(LegacyCard)
class LegacyCard: NSObject {
    @objc dynamic func subtitle() -> String {
        return "objc-v1"
    }
}
"#;
        const UNTOUCHED_HOST_MAIN: &str = r#"import AppKit
import Foundation

final class HarnessTarget: NSObject {
    weak var button: NSButton?
    @objc func onTap(_ sender: Any?) {
        let g = Greeter()
        let c = LegacyCard()
        button?.title = "Paid (\(g.banner())) (\(c.subtitle()))"
    }
}

@main
struct UntouchedAppKitHostMain {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)

        let win = NSWindow(
            contentRect: NSRect(x: -4000, y: -4000, width: 320, height: 400),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        win.orderOut(nil)
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: 400))
        win.contentView = root

        // Place button near visual TOP of unflipped root (`y = 340` bottom-left -> `y = 28` top-left!)
        let target = HarnessTarget()
        let btn = NSButton(frame: NSRect(x: 20, y: 340, width: 140, height: 32))
        btn.title = "Pay Now"
        btn.target = target
        btn.action = #selector(HarnessTarget.onTap(_:))
        target.button = btn
        root.addSubview(btn)

        let field = NSTextField(frame: NSRect(x: 20, y: 260, width: 200, height: 28))
        field.stringValue = "initial"
        root.addSubview(field)

        DispatchQueue.global().asyncAfter(deadline: .now() + 8.0) {
            _exit(0)
        }
        withExtendedLifetime((win, target)) {
            RunLoop.main.run(until: Date().addingTimeInterval(8.0))
        }
    }
}
"#;
        let mut h = Sha256::new();
        h.update(UNTOUCHED_HOST_GREETER.as_bytes());
        h.update(b"\0");
        h.update(UNTOUCHED_HOST_MAIN.as_bytes());
        let key = &hex::encode(h.finalize())[..12];

        let cache_dir = default_hot_agent_cache_dir();
        fs::create_dir_all(&cache_dir).unwrap();
        let host_bin = cache_dir.join(format!(
            "test_untouched_appkit_host_{}_{}",
            std::env::consts::ARCH,
            key
        ));

        if !host_bin.is_file() {
            let tmp = tempfile::tempdir().unwrap();
            let g_path = tmp.path().join("Greeter.swift");
            let m_path = tmp.path().join("HostMain.swift");
            let staged_bin = tmp.path().join("host_bin");
            fs::write(&g_path, UNTOUCHED_HOST_GREETER).unwrap();
            fs::write(&m_path, UNTOUCHED_HOST_MAIN).unwrap();

            let mut build = Command::new("/usr/bin/xcrun");
            build.args(["swiftc", "-parse-as-library", "-module-name", "CanvasHotHost"]);
            for flag in hot_reload_host_flags() {
                build.arg(flag);
            }
            build
                .arg(&g_path)
                .arg(&m_path)
                .arg("-o")
                .arg(&staged_bin)
                .env("TMPDIR", tmp.path());
            let out = build.output().expect("compile untouched AppKit host");
            assert!(
                out.status.success(),
                "untouched AppKit host swiftc failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let tmp_dest = cache_dir.join(format!(".host_{key}.{}.tmp", std::process::id()));
            fs::copy(&staged_bin, &tmp_dest).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&tmp_dest).unwrap().permissions();
                perms.set_mode(0o755);
                let _ = fs::set_permissions(&tmp_dest, perms);
            }
            let _ = fs::rename(&tmp_dest, &host_bin);
        }

        // Also ensure iOS Simulator `libXCLoomHotAgent` dylib builds & signs cleanly once per cache!
        let _ = ensure_hot_agent_dylib(ApplePlatform::IosSimulator, std::env::consts::ARCH, None);

        let live_swap_src = r#"import Foundation
struct Greeter { func banner() -> String { "v2-live" } }
@objc(XCLoomHotPatch_LegacyCard)
class XCLoomHotPatch_LegacyCard: NSObject { @objc dynamic func subtitle() -> String { "objc-v2" } }
"#;
        let mut p_hash = Sha256::new();
        p_hash.update(live_swap_src.as_bytes());
        p_hash.update(xcloom_canvas::XCLOOM_HOT_REBIND_C.as_bytes());
        let p_key = &hex::encode(p_hash.finalize())[..12];
        let live_swap_dylib = cache_dir.join(format!(
            "test_live_swap_{}_{}.dylib",
            std::env::consts::ARCH,
            p_key
        ));
        if !live_swap_dylib.is_file() {
            let tmp = tempfile::tempdir().unwrap();
            let sf = tmp.path().join("LiveSwap.swift");
            fs::write(&sf, live_swap_src).unwrap();
            let compiled = compile_hot_patch(&HotPatchCompileRequest {
                swift_file: sf,
                module_name: "CanvasHotHost".to_string(),
                output_dir: tmp.path().join("out"),
                patch_gen: 1,
                sdk_path: None,
                target_triple: None,
                extra_swift_flags: Vec::new(),
                control_port: None,
            })
            .expect("compile cached LiveSwap.dylib");
            let tmp_dest = cache_dir.join(format!(".swap_{p_key}.{}.tmp", std::process::id()));
            fs::copy(&compiled.dylib_path, &tmp_dest).unwrap();
            let _ = fs::rename(&tmp_dest, &live_swap_dylib);
        }

        SharedMacHotFixture {
            agent_dylib,
            untouched_host_bin: host_bin,
            live_swap_dylib,
        }
    })
}

#[test]
fn cow_fork_fanout_layout_promote_and_confinement() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let app_dir = tmp.path().join("DemoApp");
    fs::create_dir_all(app_dir.join("Sources")).unwrap();
    fs::write(
        app_dir.join("Sources/ContentView.swift"),
        "struct ContentView {\n    func title() -> String { \"Hello v1\" }\n}\n",
    )
    .unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&app_dir, Some("Home Screen")).expect("init canvas");
    assert_eq!(ws.graph().nodes.len(), 1);
    let root_id = ws.graph().root_node_id.clone();
    // No preview host has rendered anything yet: no frame may exist (never a placeholder).
    assert!(!ws.get_node(&root_id).unwrap().frame_png_path.exists());
    assert!(ws.node_preview_state(&root_id).unwrap().frame.is_none());

    // 1. Verify the fork isolates worktrees. Fork time is measured by
    //    scripts/bench/bench-canvas.sh and recorded in docs/claims-ledger.md; it varies
    //    with machine load and repository size, so it is not asserted here.
    let variant_a = ws
        .fork_node(
            &root_id,
            Some("Agent A · Compact Header"),
            BranchAxis::Variant,
            None,
            None,
        )
        .expect("fork variant A");

    ws.write_node_file(
        &variant_a.id,
        "Sources/ContentView.swift",
        "struct ContentView {\n    func title() -> String { \"Variant A v2\" }\n    func subtitle() -> String { \"Fast\" }\n}\n",
    )
    .expect("write_node_file in variant A");

    // Root file MUST remain untouched!
    let root_txt = ws
        .read_node_file(&root_id, "Sources/ContentView.swift")
        .unwrap();
    assert!(root_txt.contains("Hello v1"));
    let var_stat = ws.get_node(&variant_a.id).unwrap().diff_stat.clone();
    assert_eq!(var_stat.files_changed, 1);
    assert!(var_stat.insertions >= 1);

    // 2. Verify list_node_swift_files
    let swift_files = ws.list_node_swift_files(&variant_a.id).unwrap();
    assert_eq!(swift_files, vec!["Sources/ContentView.swift".to_string()]);

    // 3. Verify 4-way FanOut (`Dark Mode`, `Compact 375x667`, `Accessibility 200%`, `RTL ar`)
    let fanout_nodes = ws.fanout_node(&variant_a.id).expect("4-way fanout");
    assert_eq!(fanout_nodes.len(), 4);
    assert_eq!(fanout_nodes[0].env.appearance, "dark");
    assert_eq!(
        (fanout_nodes[1].env.width_pt, fanout_nodes[1].env.height_pt),
        (375, 667)
    );
    assert_eq!(fanout_nodes[2].env.dynamic_type, "xxxl");
    assert_eq!(fanout_nodes[3].env.locale, "ar");

    for fn_node in &fanout_nodes {
        // Fan-out children have no live host: they report "no live preview" instead of a picture.
        assert!(!fn_node.frame_png_path.exists());
        let preview = ws.node_preview_state(&fn_node.id).unwrap();
        assert!(!preview.live && preview.frame.is_none());
    }

    // 4. Verify Flow branching on interaction (`branch_flow: true`) + `auto_layout_tree`
    let flow_child = ws
        .record_node_action(
            &variant_a.id,
            serde_json::json!({"op": "tap", "target": "@e3"}),
            true,
            Some("Checkout Sheet"),
        )
        .expect("branch_flow action");
    assert_eq!(flow_child.axis, BranchAxis::Flow);
    assert_eq!(flow_child.replay_actions.len(), 1);

    ws.auto_layout_tree().expect("auto_layout_tree");

    // 5. Adversarial path-traversal & symlink-escape rejection on `write_node_file` & `read_node_file`
    for evil_rel in [
        "../escape.swift",
        "Sources/../../escape.swift",
        "/etc/hosts",
        ".git/config",
        ".xcloom/canvas/canvas_graph.json",
        "Sources/./ContentView.swift",
        r"Sources\Evil.swift",
    ] {
        assert!(
            ws.write_node_file(&variant_a.id, evil_rel, "pwned")
                .is_err(),
            "expected write_node_file to reject '{evil_rel}'"
        );
        assert!(
            ws.read_node_file(&variant_a.id, evil_rel).is_err(),
            "expected read_node_file to reject '{evil_rel}'"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tmp.path().join("outside_secret.swift");
        fs::write(&outside, "TOP_SECRET").unwrap();
        let var_wt = ws.get_node(&variant_a.id).unwrap().worktree_dir.clone();
        symlink(&outside, var_wt.join("Sources/LinkEscape.swift")).unwrap();
        assert!(
            ws.read_node_file(&variant_a.id, "Sources/LinkEscape.swift")
                .is_err(),
            "symlinked file read must be blocked"
        );
        assert!(
            ws.write_node_file(&variant_a.id, "Sources/LinkEscape.swift", "overwrite")
                .is_err(),
            "symlinked file write must be blocked"
        );
    }

    // 6. Promote winning node back to root & delete leaf node
    let promoted = ws
        .promote_node(&variant_a.id, Some("compact-header"), true)
        .expect("promote_node");
    assert!(promoted.applied_to_root);
    assert!(promoted.patch_path.is_file());
    let updated_root_txt = fs::read_to_string(app_dir.join("Sources/ContentView.swift")).unwrap();
    assert!(updated_root_txt.contains("Variant A v2"));

    assert!(ws.delete_node(&root_id).is_err(), "deleting root must fail");
    ws.delete_node(&flow_child.id).expect("delete flow leaf");
    assert!(ws.get_node(&flow_child.id).is_none());
}

fn fast_git_init_and_commit(repo_dir: &std::path::Path, files: &[(&str, &str)], message: &str) {
    use std::io::Write;
    use std::process::Stdio;

    fs::create_dir_all(repo_dir).unwrap();
    let init = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
        .status()
        .expect("git init");
    assert!(init.success());
    let _ = fs::remove_dir_all(repo_dir.join(".git/hooks"));
    let cfg_path = repo_dir.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        let _ = fs::write(&cfg_path, cfg);
    }
    let mut stream = Vec::new();
    writeln!(stream, "commit refs/heads/main").unwrap();
    writeln!(stream, "committer Test <test@example.com> 1700000000 +0000").unwrap();
    writeln!(stream, "data {}", message.len()).unwrap();
    stream.extend_from_slice(message.as_bytes());
    stream.push(b'\n');
    for (rel, body) in files {
        writeln!(stream, "M 100644 inline {rel}").unwrap();
        writeln!(stream, "data {}", body.len()).unwrap();
        stream.extend_from_slice(body.as_bytes());
        stream.push(b'\n');
    }
    let mut fi = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "core.fsync=none", "fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("git fast-import");
    fi.stdin.take().unwrap().write_all(&stream).unwrap();
    let fi_out = fi.wait_with_output().unwrap();
    assert!(fi_out.status.success());
    let co = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "core.fsync=none", "checkout", "-q", "-f", "main"])
        .status()
        .expect("git checkout");
    assert!(co.success());
}

#[test]
fn git_worktree_fork_inherits_dirty_edits_and_promotes_branch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("GitApp");
    fast_git_init_and_commit(
        &repo_dir,
        &[("App/Banner.swift", "let banner = \"v1\"\n")],
        "initial",
    );

    // Make a dirty uncommitted modification in root BEFORE forking!
    fs::write(
        repo_dir.join("App/Banner.swift"),
        "let banner = \"dirty-parent-edit\"\n",
    )
    .unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&repo_dir, Some("GitMain")).unwrap();
    let root_id = ws.graph().root_node_id.clone();
    let child = ws
        .fork_node(&root_id, Some("WinBranch"), BranchAxis::Variant, None, None)
        .unwrap();

    // Forked git worktree MUST inherit the uncommitted dirty edit from parent!
    let inherited = ws.read_node_file(&child.id, "App/Banner.swift").unwrap();
    assert_eq!(inherited, "let banner = \"dirty-parent-edit\"\n");

    ws.write_node_file(
        &child.id,
        "App/Banner.swift",
        "let banner = \"promoted-v3\"\n",
    )
    .unwrap();
    let promo = ws
        .promote_node(&child.id, Some("win-v3"), false)
        .expect("git promote");
    assert_eq!(promo.branch_name.as_deref(), Some("canvas/win-v3"));
    assert!(promo.commit_sha.is_some());
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn wait_for_hot_agent_ready_port(
    ready_listener: std::net::TcpListener,
    ready_port: u16,
    child: &mut std::process::Child,
) -> u16 {
    use std::io::Read;
    use std::net::TcpStream;
    use std::sync::mpsc;
    use std::time::Duration;

    let (tx, rx) = mpsc::channel::<std::io::Result<u16>>();
    let accept_handle = std::thread::spawn(move || {
        let res = ready_listener.accept().and_then(|(mut conn, _)| {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 64];
            let mut filled = 0usize;
            while filled < buf.len() {
                match conn.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        filled += n;
                        if buf[..filled].contains(&b'\n') {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            let line = std::str::from_utf8(&buf[..filled]).unwrap_or("").trim();
            let port_str = line.strip_prefix("READY ").unwrap_or(line).trim();
            port_str.parse::<u16>().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid READY payload '{line}': {e}"),
                )
            })
        });
        let _ = tx.send(res);
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(bound_port)) => {
                let _ = accept_handle.join();
                assert!(bound_port > 0, "expected non-zero kernel-assigned hot port");
                return bound_port;
            }
            Ok(Err(e)) => {
                let _ = accept_handle.join();
                panic!("failed reading XCLoomHotAgent READY port handshake: {e}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(status)) = child.try_wait() {
                    let _ = TcpStream::connect(("127.0.0.1", ready_port));
                    let _ = accept_handle.join();
                    panic!(
                        "AppKit host exited early ({status}) before XCLoomHotAgent READY callback"
                    );
                }
                if Instant::now() >= deadline {
                    let _ = TcpStream::connect(("127.0.0.1", ready_port));
                    let _ = accept_handle.join();
                    panic!("timed out after 10s waiting for XCLoomHotAgent READY callback");
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = accept_handle.join();
                panic!("ready_listener accept thread disconnected unexpectedly");
            }
        }
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn macos_real_swift_tx_and_objc_hot_reload_swaps_in_process() {
    use std::net::TcpListener;

    let fixture = shared_mac_hot_fixture();
    let tmp = tempfile::tempdir().expect("tempdir");
    let patch_out_dir = tmp.path().join("patches");
    fs::create_dir_all(&patch_out_dir).unwrap();

    struct ChildKillGuard(std::process::Child);
    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let ready_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ready_port = ready_listener.local_addr().unwrap().port();

    // Spawn the UNTOUCHED AppKit host injecting `libXCLoomHotAgent.dylib` strictly via `DYLD_INSERT_LIBRARIES`!
    let runner_token = "xcloom-test-token-live-swap-123456";
    let child = Command::new(&fixture.untouched_host_bin)
        .envs(hot_agent_injection_env_with_token(
            &fixture.agent_dylib,
            0,
            false,
            runner_token,
        ))
        .env("XCLOOM_HOT_PORT", "0")
        .env("XCLOOM_NODE_PORT", "0")
        .env("XCLOOM_HOT_READY_PORT", ready_port.to_string())
        .env("TMPDIR", tmp.path())
        .spawn()
        .expect("spawn untouched host with DYLD_INSERT_LIBRARIES");
    let mut guard = ChildKillGuard(child);

    // Zero-sleep event-driven readiness synchronization + flush initial AppKit WindowServer turn via GET /tree!
    let port = wait_for_hot_agent_ready_port(ready_listener, ready_port, &mut guard.0);
    register_hot_agent_token(port, runner_token);
    {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let mut warm = TcpStream::connect(("127.0.0.1", port)).expect("connect warm /tree");
        let warm_req = format!(
            "GET /tree HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nConnection: close\r\n\r\n"
        );
        warm.write_all(warm_req.as_bytes()).unwrap();
        let mut sink = Vec::new();
        let _ = warm.read_to_end(&mut sink);
    }

    // Write v2 patch file updating BOTH the internal Swift struct method AND Objective-C class via `XCLoomHotPatch_LegacyCard`!
    let greeter_v2 = tmp.path().join("GreeterPatch.swift");
    fs::write(
        &greeter_v2,
        r#"import Foundation

struct Greeter {
    func banner() -> String {
        return "v2-hot-swapped-live!"
    }
}

@objc(XCLoomHotPatch_LegacyCard)
class XCLoomHotPatch_LegacyCard: NSObject {
    @objc dynamic func subtitle() -> String {
        return "objc-v2-hot-swapped!"
    }
}
"#,
    )
    .unwrap();

    let outcome = compile_hot_patch(&HotPatchCompileRequest {
        swift_file: greeter_v2.clone(),
        module_name: "CanvasHotHost".to_string(),
        output_dir: patch_out_dir.clone(),
        patch_gen: 1,
        sdk_path: None,
        target_triple: None,
        extra_swift_flags: Vec::new(),
        control_port: Some(port),
    })
    .expect("compile_hot_patch & live reload");

    assert!(outcome.dylib_path.is_file());
    assert!(outcome.reloaded, "expected live POST /reload to succeed");
    let reload_ms = outcome
        .reload_ms
        .expect("expected reload_ms on live reload");
    let perf_strict = std::env::var("XCLOOM_PERF").ok().as_deref() == Some("1");
    let max_reload_ms = if perf_strict { 50.0 } else { 2_000.0 };
    assert!(
        reload_ms < max_reload_ms,
        "expected live AppKit POST /reload < {max_reload_ms}ms, took {reload_ms:.2}ms"
    );
    assert!(
        outcome.rebound_swift >= 1,
        "expected rebound_swift >= 1, got {outcome:#?}"
    );
    assert!(
        outcome.rebound_objc >= 1,
        "expected rebound_objc >= 1, got {outcome:#?}"
    );
    assert!(outcome.rebound_symbols >= 2);
    let max_compile_ms = if perf_strict { 2_500.0 } else { 20_000.0 };
    assert!(
        outcome.compile_ms < max_compile_ms,
        "expected fast single-file dylib compile < {max_compile_ms}ms, got {:.1}ms",
        outcome.compile_ms
    );

    // Also verify mismatched `-module-name` yields `rebound_symbols == 0` with a clear warning diagnostic!
    let mismatch_swift = tmp.path().join("MismatchPatch.swift");
    fs::write(
        &mismatch_swift,
        "struct Greeter { func banner() -> String { \"wrong-mod\" } }\n",
    )
    .unwrap();
    let mismatch_res = try_compile_hot_patch(
        &HotPatchCompileRequest {
            swift_file: mismatch_swift,
            module_name: "WrongModuleName".to_string(),
            output_dir: patch_out_dir,
            patch_gen: 2,
            sdk_path: None,
            target_triple: None,
            extra_swift_flags: Vec::new(),
            control_port: Some(port),
        },
        None,
    )
    .unwrap();
    assert!(mismatch_res.succeeded);
    assert_eq!(mismatch_res.rebound_symbols, 0);
    assert!(
        mismatch_res
            .diagnostics
            .iter()
            .any(|d| d.severity == "warning" && d.message.contains("0 symbols were rebound")),
        "expected zero-rebound warning diagnostic, got {:#?}",
        mismatch_res.diagnostics
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn companion_ux_screens_pins_variants_diff_versions_seed_pr_and_diagnostics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let app_dir = tmp.path().join("StudioApp");
    fs::create_dir_all(app_dir.join("Sources")).unwrap();

    fs::write(
        app_dir.join("Sources/CheckoutScreen.swift"),
        r#"import Foundation

// Deep link entry: "demoapp://checkout/summary"
struct CheckoutScreen: View {
    func headerText() -> String { "Checkout v1" }
}

#Preview("Checkout Dark") {
    CheckoutScreen()
}
"#,
    )
    .unwrap();
    fs::write(
        app_dir.join("Sources/ProfileView.swift"),
        "struct ProfileView: View {}\nstruct ProfileView_Previews: PreviewProvider {}\n",
    )
    .unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&app_dir, Some("Main App")).unwrap();
    let root_id = ws.graph().root_node_id.clone();

    // 1. Screen & #Preview discovery + 1-click populate_screen_gallery
    let screens = ws.discover_app_screens().expect("discover_app_screens");
    assert!(screens.iter().any(|s| s.name == "CheckoutScreen"));
    assert!(screens
        .iter()
        .any(|s| s.name == "Checkout Dark" && s.kind == "preview"));
    assert!(screens.iter().any(|s| s.name == "ProfileView"));
    assert_eq!(
        screens[0].deep_link_url.as_deref(),
        Some("demoapp://checkout/summary")
    );

    let populated = ws
        .populate_screen_gallery()
        .expect("populate_screen_gallery");
    assert!(populated.len() >= 3);
    // Idempotency: calling populate_screen_gallery again creates 0 duplicate nodes!
    assert_eq!(ws.populate_screen_gallery().unwrap().len(), 0);

    // 5. Golden Seed container + 5-way FanOut with `Pseudo 2x Text`
    let root_cont = ws
        .get_node(&root_id)
        .unwrap()
        .container_dir
        .clone()
        .unwrap();
    fs::write(
        root_cont.join("auth_session.json"),
        br#"{"token":"golden-seed"}"#,
    )
    .unwrap();
    let seed_dir = ws
        .save_seed_container(&root_id)
        .expect("save_seed_container");
    assert!(seed_dir.join("auth_session.json").is_file());

    let target_node_id = populated[0].id.clone();
    let applied_cont = ws
        .apply_seed_container(&target_node_id)
        .expect("apply_seed_container");
    assert!(applied_cont.join("auth_session.json").is_file());

    let fanned_5 = ws
        .fanout_node_with_pseudo(&target_node_id, true)
        .expect("5-way fanout with pseudo_2x");
    assert_eq!(fanned_5.len(), 5);
    assert!(fanned_5[4].env.pseudo_locale_2x);

    // 2. Spatial Pin Comments + Hermetic Shell Script `spawn_prompt_variants`
    let pin = ws
        .add_pin_comment(
            &target_node_id,
            0.42,
            0.18,
            Some("@e2".to_string()),
            Some("Founder"),
            "Tighten card padding & contrast",
        )
        .expect("add_pin_comment");
    assert_eq!(pin.id, "pin-1");

    let agent_script = tmp.path().join("mock_agent.sh");
    xcloom_test_support::write_cached_stub_script(
        &agent_script,
        "#!/bin/sh\nset -eu\nprintf '// Variant %s: %s\\n' \"$XCLOOM_VARIANT_INDEX\" \"$XCLOOM_PROMPT\" >> Sources/ProfileView.swift\n",
    );

    let cmd_tpl = format!(
        "{} {{worktree}} {{node_id}} {{prompt}}",
        agent_script.display()
    );
    let variants = ws
        .spawn_prompt_variants(
            &target_node_id,
            "Explore bolder CTA button",
            2,
            Some(&cmd_tpl),
        )
        .expect("spawn_prompt_variants");
    assert_eq!(variants.len(), 2);
    // The agent appended a line: the variant is "edited" (nothing was hot-reloaded).
    assert_eq!(variants[0].agent_status.as_deref(), Some("edited"));
    let v1_code = ws
        .read_node_file(&variants[0].id, "Sources/ProfileView.swift")
        .unwrap();
    assert!(v1_code.contains("Tighten card padding"));
    let _ = ws
        .set_pin_comment_resolved(&target_node_id, &pin.id, true)
        .unwrap();

    // 3 & 6. Code diff always; visual pixel diff + PR bundle only with frames from a real host.
    let no_frames = ws
        .compare_nodes(&root_id, &variants[0].id)
        .expect("compare_nodes without frames");
    assert!(no_frames.visual_diff.is_none());
    assert!(no_frames.visual_unavailable_reason.is_some());
    assert!(no_frames.unified_diff.contains("Sources/ProfileView.swift"));
    assert!(ws
        .export_pr_bundle(&variants[0].id, Some(&tmp.path().join("pr_out")))
        .is_err());

    // Record two genuinely different captured PNG frames (as a preview host would).
    let frame = |shade: u8| {
        xcloom_sim::png_diff::encode_png_rgba(&xcloom_sim::png_diff::RgbaImage {
            width: 8,
            height: 8,
            pixels: [shade, shade, shade, 255].repeat(64),
        })
        .unwrap()
    };
    ws.store_captured_frame(&root_id, &frame(20), "live_host", "macos_nshostingview")
        .unwrap();
    // The PR bundle compares a node against its parent (the populated screen node).
    ws.store_captured_frame(
        &target_node_id,
        &frame(60),
        "live_host",
        "macos_nshostingview",
    )
    .unwrap();
    ws.store_captured_frame(
        &variants[0].id,
        &frame(220),
        "live_host",
        "macos_nshostingview",
    )
    .unwrap();
    let cmp = ws
        .compare_nodes(&root_id, &variants[0].id)
        .expect("compare_nodes");
    assert!(cmp.changed_ratio.unwrap() > 0.0);
    assert!(cmp.diff_heatmap_path.as_ref().unwrap().is_file());
    assert!(cmp.unified_diff.contains("Sources/ProfileView.swift"));

    let pr_bundle = ws
        .export_pr_bundle(&variants[0].id, Some(&tmp.path().join("pr_out")))
        .expect("export_pr_bundle");
    assert!(pr_bundle.markdown_path.is_file());
    assert!(pr_bundle.before_png_path.is_file());
    assert!(pr_bundle.after_png_path.is_file());
    assert!(pr_bundle.diff_png_path.is_file());
    assert!(pr_bundle.markdown.contains("Pixel-Diff Heatmap"));

    // 4. Autosave Version Checkpoints & Non-Destructive Time-Travel Restore
    let var_id = variants[0].id.clone();
    ws.write_node_file(&var_id, "Sources/ProfileView.swift", "// v2 state\n")
        .unwrap();
    if let Some(n) = ws.get_node_mut(&var_id) {
        n.patch_gen = 2;
    }
    ws.save_node_version_checkpoint(&var_id, Some(152.0))
        .expect("save v2 checkpoint");
    let versions = ws.list_node_versions(&var_id).expect("list_node_versions");
    assert!(versions.len() >= 2);

    ws.restore_node_version(&var_id, 1, false)
        .expect("restore v1 in-place");
    assert!(ws
        .read_node_file(&var_id, "Sources/ProfileView.swift")
        .unwrap()
        .contains("Explore bolder CTA"));
    // Later checkpoint v2 MUST still exist for forward time-travel!
    assert!(ws
        .list_node_versions(&var_id)
        .unwrap()
        .iter()
        .any(|e| e.version == 2));

    // 7. Non-Destructive Compiler Diagnostics (`apply_and_compile_hot_patch`) on macOS
    #[cfg(target_os = "macos")]
    {
        let good_png_before = fs::read(&ws.get_node(&var_id).unwrap().frame_png_path).unwrap();
        let bad_res = ws
            .apply_and_compile_hot_patch(
                &var_id,
                "Sources/BrokenPatch.swift",
                "import Foundation\nfunc broken() -> Int {\n    return \"not-an-int\"\n}\n",
                Some("StudioApp"),
                Vec::new(),
            )
            .expect("non-destructive compile must return Ok with diagnostics");
        assert!(!bad_res.succeeded);
        assert!(!bad_res.diagnostics.is_empty());
        let node_after_err = ws.get_node(&var_id).unwrap();
        assert_eq!(node_after_err.status, "compile_error");
        assert_eq!(node_after_err.last_diagnostics[0].line, Some(3));
        let png_after_err = fs::read(&node_after_err.frame_png_path).unwrap();
        assert_eq!(
            good_png_before, png_after_err,
            "syntax/type error MUST keep the last-good frame PNG intact"
        );
    }
}

#[test]
fn extra_swift_flags_validation_blocks_plugins_drivers_outputs_and_outside_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let app_dir = tmp.path().join("SafeApp");
    let outside_dir = tmp.path().join("OutsideEvil");
    fs::create_dir_all(app_dir.join("Sources")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(app_dir.join("Sources/Patch.swift"), "let x = 1\n").unwrap();

    // Valid confined flags MUST pass.
    let valid_flags = vec![
        "-DDEBUG".to_string(),
        "-warnings-as-errors".to_string(),
        "-I".to_string(),
        "Sources".to_string(),
    ];
    validate_extra_swift_flags(&valid_flags, Some(&app_dir))
        .expect("safe confined flags must be allowed");

    let dangerous_cases: Vec<Vec<&str>> = vec![
        vec!["@evil.resp"],
        vec!["-load-plugin-executable", "/tmp/evil#Macro"],
        vec!["-load-plugin-executable=/tmp/evil#Macro"],
        vec!["-load-plugin-library", "/tmp/libevil.dylib"],
        vec!["-plugin-path", "/tmp/plugins"],
        vec![
            "-external-plugin-path",
            "/tmp/plugins#/usr/bin/swift-plugin-server",
        ],
        vec!["-Xfrontend", "-load-plugin-library"],
        vec!["-Xcc", "-include"],
        vec!["-Xcc-include"],
        vec!["-Xlinker", "-dylib"],
        vec!["-Xllvm", "-print-after-all"],
        vec!["-o", "/tmp/clobber.dylib"],
        vec!["-emit-objc-header-path=/tmp/clobber.h"],
        vec!["-save-temps"],
        vec!["-serialize-diagnostics-path", "/tmp/diag.dia"],
        vec!["-index-store-path", "/tmp/idx"],
        vec!["-I", "../OutsideEvil"],
        vec!["-F", outside_dir.to_str().unwrap()],
        vec!["-L/var/tmp"],
    ];

    for bad in dangerous_cases {
        let flags: Vec<String> = bad.iter().map(|s| (*s).to_string()).collect();
        assert!(
            validate_extra_swift_flags(&flags, Some(&app_dir)).is_err(),
            "expected validate_extra_swift_flags to reject {flags:?}"
        );
        let req = HotPatchCompileRequest {
            swift_file: app_dir.join("Sources/Patch.swift"),
            output_dir: app_dir.join("Out"),
            patch_gen: 1,
            module_name: "SafeApp".to_string(),
            sdk_path: None,
            target_triple: None,
            control_port: None,
            extra_swift_flags: flags.clone(),
        };
        assert!(
            try_compile_hot_patch(&req, Some(&app_dir)).is_err(),
            "expected try_compile_hot_patch to reject {flags:?}"
        );
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_dir, app_dir.join("SymInclude")).unwrap();
        let sym_flags = vec!["-I".to_string(), "SymInclude".to_string()];
        assert!(
            validate_extra_swift_flags(&sym_flags, Some(&app_dir)).is_err(),
            "symlinked search path escaping repo_root must be rejected"
        );
    }
}

#[test]
fn untrusted_canvas_graph_and_version_metadata_paths_are_reanchored_and_symlinks_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let app_dir = tmp.path().join("UntrustedRepo");
    let victim_dir = tmp.path().join("VictimOutside");
    fs::create_dir_all(app_dir.join("Sources")).unwrap();
    fs::create_dir_all(&victim_dir).unwrap();
    fs::write(victim_dir.join("keep.txt"), "precious-outside-file").unwrap();
    fs::write(app_dir.join("Sources/Main.swift"), "struct MainView {}\n").unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&app_dir, Some("Root")).unwrap();
    let root_id = ws.graph().root_node_id.clone();
    let child = ws
        .fork_node(&root_id, Some("Child"), BranchAxis::Variant, None, None)
        .unwrap();
    ws.write_node_file(
        &child.id,
        "Sources/Main.swift",
        "struct MainView { let v = 1 }\n",
    )
    .unwrap();
    ws.save_node_version_checkpoint(&child.id, Some(42.0))
        .unwrap();

    // Poison `canvas_graph.json` with out-of-workspace paths!
    let graph_path = app_dir.join(".xcloom/canvas/canvas_graph.json");
    let mut raw_graph: serde_json::Value =
        serde_json::from_slice(&fs::read(&graph_path).unwrap()).unwrap();
    for node_obj in raw_graph["nodes"].as_array_mut().unwrap() {
        if node_obj["id"].as_str() == Some(&child.id) {
            node_obj["worktree_dir"] = serde_json::json!(victim_dir);
            node_obj["frame_png_path"] = serde_json::json!(victim_dir.join("clobber.png"));
            node_obj["tree_json_path"] = serde_json::json!(victim_dir.join("clobber.json"));
            node_obj["container_dir"] = serde_json::json!(&victim_dir);
        }
    }
    fs::write(&graph_path, serde_json::to_vec_pretty(&raw_graph).unwrap()).unwrap();

    // Poison `versions/v1.json` with outside `frame_png_path` and `patch_path`!
    let v1_meta_path = app_dir
        .join(".xcloom/canvas/nodes")
        .join(&child.id)
        .join("versions/v1.json");
    let mut v1_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&v1_meta_path).unwrap()).unwrap();
    v1_json["frame_png_path"] = serde_json::json!(victim_dir.join("keep.txt"));
    v1_json["patch_path"] = serde_json::json!(victim_dir.join("keep.txt"));
    fs::write(&v1_meta_path, serde_json::to_vec_pretty(&v1_json).unwrap()).unwrap();

    // Reload workspace and verify every poisoned path was deterministically re-anchored inside `.xcloom/canvas/`!
    let mut reloaded =
        CanvasWorkspace::init_or_load(&app_dir, None).expect("reload poisoned graph");
    let canonical_canvas = fs::canonicalize(app_dir.join(".xcloom/canvas")).unwrap();
    let safe_child = reloaded.get_node(&child.id).unwrap().clone();
    assert!(
        safe_child.worktree_dir.starts_with(&canonical_canvas),
        "worktree_dir was not re-anchored: {:?}",
        safe_child.worktree_dir
    );
    assert!(safe_child.frame_png_path.starts_with(&canonical_canvas));
    assert!(safe_child
        .tree_json_path
        .as_ref()
        .unwrap()
        .starts_with(&canonical_canvas));
    assert!(safe_child
        .container_dir
        .as_ref()
        .unwrap()
        .starts_with(&canonical_canvas));

    let vers = reloaded.list_node_versions(&child.id).unwrap();
    assert_eq!(vers.len(), 1);
    assert!(vers[0].frame_png_path.starts_with(&canonical_canvas));
    assert!(vers[0].patch_path.starts_with(&canonical_canvas));

    reloaded.restore_node_version(&child.id, 1, false).unwrap();
    fs::create_dir_all(safe_child.container_dir.as_ref().unwrap()).unwrap();
    reloaded.save_seed_container(&child.id).unwrap();
    reloaded.apply_seed_container(&child.id).unwrap();
    assert_eq!(
        fs::read_to_string(victim_dir.join("keep.txt")).unwrap(),
        "precious-outside-file",
        "outside directory MUST never be touched or wiped"
    );

    #[cfg(unix)]
    {
        let sym_repo = tmp.path().join("SymlinkedXcloomRepo");
        fs::create_dir_all(&sym_repo).unwrap();
        std::os::unix::fs::symlink(&victim_dir, sym_repo.join(".xcloom")).unwrap();
        let Err(err) = CanvasWorkspace::init_or_load(&sym_repo, None) else {
            panic!("symlinked .xcloom must be rejected");
        };
        assert!(
            err.to_string().contains("symlink escape"),
            "unexpected error for symlinked .xcloom: {err}"
        );
    }
}

#[test]
fn git_untracked_files_diff_stat_unified_patch_deletion_sync_and_compile_error_frame_guard() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("GitUntrackedRepo");
    fast_git_init_and_commit(
        &repo_dir,
        &[
            ("Sources/Main.swift", "let main = 1\n"),
            ("Sources/Obsolete.swift", "let legacy = true\n"),
        ],
        "init",
    );

    let mut ws = CanvasWorkspace::init_or_load(&repo_dir, Some("Root")).unwrap();
    let root_id = ws.graph().root_node_id.clone();
    let variant = ws
        .fork_node(
            &root_id,
            Some("NewFileAndDelete"),
            BranchAxis::Variant,
            None,
            None,
        )
        .unwrap();

    // 1. Add a brand-new untracked file in the git worktree!
    ws.write_node_file(
        &variant.id,
        "Sources/NewBadgeView.swift",
        "struct NewBadgeView {\n    let title = \"NEW\"\n}\n",
    )
    .unwrap();
    let stat_after_add = ws.get_node(&variant.id).unwrap().diff_stat.clone();
    assert_eq!(
        stat_after_add.files_changed, 1,
        "untracked new file in git worktree must be counted in diff_stat"
    );
    assert!(stat_after_add.insertions >= 3);

    let cp1 = ws
        .save_node_version_checkpoint(&variant.id, Some(88.0))
        .unwrap();
    let cp1_patch = fs::read_to_string(&cp1.patch_path).unwrap();
    assert!(
        cp1_patch.contains("Sources/NewBadgeView.swift")
            && cp1_patch.contains("+struct NewBadgeView"),
        "checkpoint patch must include untracked new file hunk, got:\n{cp1_patch}"
    );

    // 2. Delete `Sources/Obsolete.swift` in variant and verify `promote_node(..., apply_to_root: true)` syncs deletion!
    let variant_wt = ws.get_node(&variant.id).unwrap().worktree_dir.clone();
    fs::remove_file(variant_wt.join("Sources/Obsolete.swift")).unwrap();
    let promo = ws
        .promote_node(&variant.id, Some("clean-up-obsolete"), true)
        .expect("promote_node with deletion");
    let winner_patch = fs::read_to_string(&promo.patch_path).unwrap();
    assert!(winner_patch.contains("Sources/NewBadgeView.swift"));
    assert!(winner_patch.contains("Sources/Obsolete.swift"));
    assert!(
        repo_dir.join("Sources/NewBadgeView.swift").is_file(),
        "promoted new file must exist in repo_root"
    );
    assert!(
        !repo_dir.join("Sources/Obsolete.swift").exists(),
        "deleted file in promoted worktree must be deleted from repo_root"
    );

    // 3. Verify `refresh_node_diff_stat` never overwrites `frame.png` when `status == "compile_error"`.
    let custom_good_png = b"LAST_GOOD_FRAME_SENTINEL".to_vec();
    let frame_path = ws.get_node(&variant.id).unwrap().frame_png_path.clone();
    fs::write(&frame_path, &custom_good_png).unwrap();
    if let Some(n) = ws.get_node_mut(&variant.id) {
        n.status = "compile_error".to_string();
    }
    ws.refresh_node_diff_stat(&variant.id).unwrap();
    assert_eq!(
        fs::read(&frame_path).unwrap(),
        custom_good_png,
        "refresh_node_diff_stat must preserve last-good frame when status == compile_error"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn macos_and_ios_hot_agent_swift_typecheck_and_live_loopback_tree_and_act() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let fixture = shared_mac_hot_fixture();
    let tmp = tempfile::tempdir().expect("tempdir");

    // Launch the shared untouched AppKit host via `DYLD_INSERT_LIBRARIES` + `XCLOOM_HOT_READY_PORT` (ZERO `sleep`!)
    struct ChildKillGuard(std::process::Child);
    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let ready_listener = TcpListener::bind("127.0.0.1:0").expect("bind ready listener");
    let ready_port = ready_listener.local_addr().unwrap().port();

    let runner_token = "xcloom-test-token-offscreen-789012";
    let child = Command::new(&fixture.untouched_host_bin)
        .envs(hot_agent_injection_env_with_token(
            &fixture.agent_dylib,
            0,
            false,
            runner_token,
        ))
        .env("XCLOOM_HOT_PORT", "0")
        .env("XCLOOM_NODE_PORT", "0")
        .env("XCLOOM_HOT_READY_PORT", ready_port.to_string())
        .env("TMPDIR", tmp.path())
        .spawn()
        .expect("spawn untouched offscreen host");
    let mut guard = ChildKillGuard(child);

    let port = wait_for_hot_agent_ready_port(ready_listener, ready_port, &mut guard.0);
    register_hot_agent_token(port, runner_token);

    fn http_raw(port: u16, req_chunks: &[&[u8]]) -> serde_json::Value {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect agent");
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for chunk in req_chunks {
            stream.write_all(chunk).expect("write chunk");
            stream.flush().unwrap();
        }
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).expect("read response");
        let resp_str = String::from_utf8_lossy(&resp);
        let (_, body) = resp_str
            .split_once("\r\n\r\n")
            .expect("HTTP response header separator");
        serde_json::from_str(body).unwrap_or_else(|e| panic!("bad JSON '{body}': {e}"))
    }

    // Verify `GET /status` reports `rebound_swift` & `rebound_objc`
    let status_req = format!(
        "GET /status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nConnection: close\r\n\r\n"
    );
    let st0 = http_raw(port, &[status_req.as_bytes()]);
    assert_eq!(st0["ok"], serde_json::json!(true));
    assert_eq!(st0["rebound_swift"], serde_json::json!(0));

    // Verify `GET /frame` returns real offscreen PNG bytes
    {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let frame_req = format!(
            "GET /frame HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(frame_req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let png_body = &raw[sep + 4..];
        assert!(
            png_body.starts_with(b"\x89PNG\r\n\x1a\n"),
            "expected offscreen AppKit PNG from GET /frame"
        );
    }

    let tree_req = format!(
        "GET /tree HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nConnection: close\r\n\r\n"
    );
    let tree1 = http_raw(port, &[tree_req.as_bytes()]);
    let elems = tree1["elements"].as_array().expect("elements array");
    let pay_btn = elems
        .iter()
        .find(|e| e["label"].as_str() == Some("Pay Now"))
        .expect("Pay Now button in /tree");
    let btn_id = pay_btn["id"].as_str().unwrap().to_string();
    let btn_y = pay_btn["frame"]["y"].as_f64().unwrap();
    assert!(
        (20.0..=40.0).contains(&btn_y),
        "expected top-left y ~ 28 for button near visual top, got {btn_y} (tree={tree1})"
    );

    let txt_field = elems
        .iter()
        .find(|e| e["role"].as_str().is_some_and(|r| r.contains("TextField")))
        .expect("TextField in /tree");
    let field_id = txt_field["id"].as_str().unwrap().to_string();

    // Hot-patch `Greeter` + `XCLoomHotPatch_LegacyCard` live via `POST /reload` before tapping the button!
    let reload_body = serde_json::to_string(&serde_json::json!({
        "dylib": fixture.live_swap_dylib.to_string_lossy()
    }))
    .unwrap();
    let reload_hdr = format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reload_body.len()
    );
    let reload_res = http_raw(port, &[reload_hdr.as_bytes(), reload_body.as_bytes()]);
    assert_eq!(reload_res["ok"], serde_json::json!(true));
    assert!(reload_res["rebound_swift"].as_u64().unwrap() >= 1);
    assert!(reload_res["rebound_objc"].as_u64().unwrap() >= 1);
    // The reload round trip is not timed here: a wall-clock bound in a test fails under load.
    // No benchmark script covers it yet, so no latency is claimed for it.

    // Send `POST /act` (`type` + `tap`) split across separate TCP_NODELAY writes!
    let type_body = format!(r#"{{"op":"type","target":"{field_id}","text":"hello-split-tcp"}}"#);
    let type_hdr = format!(
        "POST /act HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        type_body.len()
    );
    let (body_part1, body_part2) = type_body.as_bytes().split_at(8);
    let mut first_packet = type_hdr.into_bytes();
    first_packet.extend_from_slice(body_part1);
    let act_type_res = http_raw(port, &[&first_packet, body_part2]);
    assert_eq!(
        act_type_res["ok"],
        serde_json::json!(true),
        "act_type_res={act_type_res}"
    );

    let tap_body = format!(r#"{{"op":"tap","target":"{btn_id}"}}"#);
    let tap_hdr = format!(
        "POST /act HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        tap_body.len()
    );
    let act_tap_res = http_raw(port, &[tap_hdr.as_bytes(), tap_body.as_bytes()]);
    assert_eq!(
        act_tap_res["ok"],
        serde_json::json!(true),
        "act_tap_res={act_tap_res}"
    );

    let tree2_req = format!(
        "GET /tree HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {runner_token}\r\nConnection: close\r\n\r\n"
    );
    let tree2 = http_raw(port, &[tree2_req.as_bytes()]);
    unregister_hot_agent_token(port);
    let elems2 = tree2["elements"].as_array().unwrap();
    assert!(
        elems2
            .iter()
            .any(|e| e["label"].as_str() == Some("Paid (v2-live) (objc-v2)")),
        "expected NSButton tap action to invoke live hot-swapped Swift TX + ObjC methods, got {tree2}"
    );
    assert!(
        elems2
            .iter()
            .any(|e| e["label"].as_str() == Some("hello-split-tcp")),
        "expected NSTextField type action to update stringValue to 'hello-split-tcp', got {tree2}"
    );
}

#[test]
fn iphone_duo_continuity_pair_auditor_and_open_source_reuse_prompt_e2e() {
    use xcloom_canvas::layout_audit::{DUO_HINGE_CREASE_OCCLUSION, DUO_LETTERBOX_FIXED_WIDTH};

    let tmp = tempfile::tempdir().expect("tempdir");
    let app_dir = tmp.path().join("DuoPayApp");
    fs::create_dir_all(app_dir.join("Sources")).unwrap();
    fs::write(
        app_dir.join("Sources/WalletView.swift"),
        "struct WalletView { let balance = 12480 }\n",
    )
    .unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&app_dir, Some("Wallet")).unwrap();
    let pair = ws
        .spawn_duo_continuity_pair("root")
        .expect("spawn_duo_continuity_pair");
    assert_eq!(pair.len(), 2);
    let cover = &pair[0];
    let unfolded = &pair[1];
    assert_eq!((cover.env.width_pt, cover.env.height_pt), (466, 678));
    assert_eq!((unfolded.env.width_pt, unfolded.env.height_pt), (951, 669));

    // Seed unfolded tree with a fixed-393pt centered layout & crease-straddling CTA button
    let unfolded_tree = unfolded.tree_json_path.clone().unwrap();
    fs::write(
        &unfolded_tree,
        serde_json::to_vec_pretty(&serde_json::json!({
            "viewport": { "width": 951, "height": 669 },
            "elements": [
                { "id": "@win", "role": "UIWindow", "frame": { "x": 0, "y": 0, "w": 951, "h": 669 } },
                { "id": "@fixed", "role": "Card", "label": "Phone Card", "frame": { "x": 279, "y": 64, "w": 393, "h": 420 } },
                { "id": "@pay_cta", "role": "Button", "label": "Confirm Pay", "frame": { "x": 380, "y": 520, "w": 191, "h": 52 } }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let audit = ws
        .audit_node(&unfolded.id)
        .expect("audit unfolded Duo node");
    assert!(audit
        .issues
        .iter()
        .any(|i| i.code == DUO_HINGE_CREASE_OCCLUSION));
    assert!(audit
        .issues
        .iter()
        .any(|i| i.code == DUO_LETTERBOX_FIXED_WIDTH));

    // Spawning an AI variant from the unfolded Duo node injects BOTH Duo HIG critiques AND Open-Source Reuse guidance!
    let variants = ws
        .spawn_prompt_variants(&unfolded.id, "Adapt wallet for iPhone Duo", 1, None)
        .expect("spawn_prompt_variants");
    let full_prompt = variants[0].prompt.as_deref().unwrap();
    assert!(full_prompt.contains(DUO_HINGE_CREASE_OCCLUSION));
    assert!(full_prompt.contains(DUO_LETTERBOX_FIXED_WIDTH));
    assert!(full_prompt.contains("openHacking/DuoKit"));
    assert!(full_prompt.contains("iPhone-Duo-by-Examples"));
    assert!(full_prompt.contains("NavigationSplitView"));
}
