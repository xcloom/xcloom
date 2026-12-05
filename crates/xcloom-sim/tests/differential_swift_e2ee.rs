#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use xcloom_core::edge_tunnel::CloudflaredTunnelHandle;
use xcloom_sim::EdgeTunnelHostClient;

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn deterministic_high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    let mut i = 0usize;
    while i + 8 <= len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out[i..i + 8].copy_from_slice(&state.to_le_bytes());
        i += 8;
    }
    if i < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let tail = state.to_le_bytes();
        out[i..len].copy_from_slice(&tail[..len - i]);
    }
    out
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn synthetic_compressible_macho_pattern(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if len >= 32 {
        // MH_MAGIC_64 little-endian (0xfeedfacf -> cf fa ed fe)
        buf[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[12..16].copy_from_slice(&0x0000_0006u32.to_le_bytes()); // MH_DYLIB
    }
    // Realistic repeating ARM64 prologue/epilogue words + symbol table strings + alignment pages
    let motif = b"\xfd\x7b\xbf\xa9\xfd\x03\x00\x91\x20\x00\x80\xd2\xfd\x7b\xc1\xa8\xc0\x03\x5f\xd6_$s10AppFeature11ContentViewV4bodyQrvg\0__TEXT\0__LINKEDIT\0";
    let mut pos = 32.min(len);
    let mut block_idx = 0usize;
    while pos < len {
        if block_idx % 5 == 4 {
            // 4 KiB zero-padded Mach-O segment alignment page
            let z_end = (pos + 4096).min(len);
            pos = z_end;
        } else {
            let take = motif.len().min(len - pos);
            buf[pos..pos + take].copy_from_slice(&motif[..take]);
            pos += take;
        }
        block_idx += 1;
    }
    buf
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

#[cfg(unix)]
#[test]
fn host_network_invariance_and_userspace_cloudflared_command_contract() {
    let tmp = TempDir::new().unwrap();
    let registry_dir = tmp.path().join("registry");
    let args_log = tmp.path().join("captured_args.txt");
    let pid_log = tmp.path().join("captured_pid.txt");
    let mock_bin = tmp.path().join("mock-cloudflared.sh");

    let script = format!(
        "#!/bin/sh\necho \"$$\" > \"{}\"\nprintf '%s\\n' \"$@\" > \"{}\"\necho \"INF |  https://swift-edge-oracle.trycloudflare.com  |\" >&2\nexec tail -f /dev/null\n",
        pid_log.display(),
        args_log.display()
    );
    xcloom_test_support::write_cached_stub_script(&mock_bin, &script);

    let spawned_pid: i32;
    {
        let mut handle = CloudflaredTunnelHandle::spawn_with_bin_in_registry(
            &mock_bin,
            18791,
            Duration::from_secs(5),
            &registry_dir,
        )
        .expect("spawning user-space CloudflaredTunnelHandle");
        assert_eq!(
            handle.public_url,
            "https://swift-edge-oracle.trycloudflare.com"
        );
        assert!(
            handle
                .recent_stderr()
                .contains("https://swift-edge-oracle.trycloudflare.com"),
            "stderr tail must retain parsed tunnel URL, got: {}",
            handle.recent_stderr()
        );
        assert!(handle.is_alive());

        spawned_pid = std::fs::read_to_string(&pid_log)
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap();
        assert_eq!(
            handle.child_pid(),
            Some(spawned_pid as u32),
            "handle must track exact spawned child PID"
        );
        let live_records: Vec<_> = std::fs::read_dir(&registry_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            live_records.len(),
            1,
            "expected exactly 1 live PID registry record while tunnel handle is alive"
        );

        let host_client = EdgeTunnelHostClient::new()
            .unwrap()
            .with_cloudflared(handle);
        assert_eq!(
            host_client.relay_url(),
            "https://swift-edge-oracle.trycloudflare.com"
        );

        let recorded_args: Vec<String> = std::fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            recorded_args,
            vec![
                "tunnel",
                "--url",
                "http://127.0.0.1:18791",
                "--protocol",
                "http2",
                "--no-autoupdate",
            ],
            "cloudflared must run strictly in unprivileged HTTP/2 user-space Quick Tunnel mode"
        );
        for forbidden in [
            "--vpn",
            "vpn",
            "sudo",
            "utun",
            "dns",
            "route",
            "networksetup",
            "scutil",
            "--config",
            "--warp-routing",
        ] {
            assert!(
                !recorded_args.iter().any(|a| a.contains(forbidden)),
                "forbidden system-network argument '{forbidden}' found in {recorded_args:?}"
            );
        }
    }

    // Drop of `EdgeTunnelHostClient` -> `CloudflaredTunnelHandle` must kill + wait child PID immediately
    // and remove its registry record.
    let kill_rc = unsafe { libc::kill(spawned_pid, 0) };
    assert_ne!(
        kill_rc, 0,
        "child cloudflared PID {spawned_pid} must be terminated and reaped on Drop"
    );
    let remaining_records: Vec<_> = std::fs::read_dir(&registry_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        remaining_records.is_empty(),
        "Drop must clean up child PID registry record, found {remaining_records:?}"
    );
}

#[cfg(unix)]
#[test]
fn userspace_cloudflared_early_exit_without_url_returns_stderr_and_no_registry_leak() {
    let tmp = TempDir::new().unwrap();
    let registry_dir = tmp.path().join("registry");
    let mock_bin = tmp.path().join("mock-cloudflared-fail.sh");
    xcloom_test_support::write_cached_stub_script(
        &mock_bin,
        "#!/bin/sh\necho \"ERR failed to register quick tunnel\" >&2\nexit 2\n",
    );

    let err = match CloudflaredTunnelHandle::spawn_with_bin_in_registry(
        &mock_bin,
        18792,
        Duration::from_secs(5),
        &registry_dir,
    ) {
        Ok(handle) => panic!(
            "exiting without a trycloudflare.com URL must fail closed, got {}",
            handle.public_url
        ),
        Err(err) => err,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("ERR failed to register quick tunnel"),
        "error must preserve child stderr diagnostic, got: {msg}"
    );
    let remaining_records: Vec<_> = std::fs::read_dir(&registry_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        remaining_records.is_empty(),
        "early-exit failure must not leak a PID registry record, found {remaining_records:?}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod macos_differential {
    use super::*;

    /// Upper bound for a pairing, receipt or message that is expected to arrive. The waits
    /// return as soon as it does; on a heavily loaded Mac the first `dlopen` of a freshly signed
    /// dylib alone can take several seconds (syspolicyd scan), so shorter bounds made these
    /// tests fail by timing, not by behaviour. Waits that must time out keep their short bounds.
    const LOADED_MACHINE_WAIT: Duration = Duration::from_secs(60);
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::{Child, ChildStdin, ChildStdout, Command as TokioCommand};
    use xcloom_core::edge_tunnel::{
        PayloadEncoding, TunnelDirection, TunnelEnvelope, TunnelFrameKind, CHUNK_PLAINTEXT_BYTES,
        INLINE_MAX_COMPRESSED_BYTES, MAX_CHUNK_CIPHERTEXT_BYTES, ROOM_TOKEN_HEADER,
    };
    use xcloom_edge_relay::spawn_local_edge_relay;
    use xcloom_sim::{TunnelPayloadKind, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT};

    /// High-entropy pairing secrets (>= 128 bits) used where a test needs a fixed value.
    const PAIR_SECRET_A: &str = "Vt3qP9wKx7LmR2sYb8NcJ4hFd6gZa1Ue";
    const PAIR_SECRET_B: &str = "Qe5rT8yUi1oPa4sDf7gHj0kLz3xCv6Bn";

    /// Host client bound to a process-local relay (random create token) that does not wait for
    /// receipts inside `push_payload_bytes` (these differential tests drive acks explicitly).
    fn manual_ack_host(create_token: &str) -> EdgeTunnelHostClient {
        EdgeTunnelHostClient::new()
            .unwrap()
            .with_create_room_token(Some(create_token.to_string()))
            .with_ack_timeout(None)
    }

    const SWIFT_ORACLE_DRIVER: &str = r#"
import Foundation
import CryptoKit
import Compression

@main
struct SwiftE2eeDifferentialDriver {
    static func writeJsonLine(_ obj: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: obj) else { return }
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0a]))
    }

    static func main() async {
        // Keep the agent's persistent store out of the user's Keychain / Application Support.
        if ProcessInfo.processInfo.environment["XCLOOM_AGENT_STATE_DIR"] == nil {
            let dir = (NSTemporaryDirectory() as NSString).appendingPathComponent("xcloom-oracle-agent-\(getpid())")
            setenv("XCLOOM_AGENT_STATE_DIR", dir, 1)
        }
        var client: XCLoomEdgeTunnelClient? = nil
        var notifCount = 0
        let obs = NotificationCenter.default.addObserver(
            forName: XCLoomHotAgent.hotReloadNotification,
            object: nil,
            queue: nil
        ) { _ in
            notifCount += 1
        }
        defer { NotificationCenter.default.removeObserver(obs) }

        // Read stdin asynchronously so the main dispatch queue stays free for the agent's
        // `DispatchQueue.main.sync` dlopen path.
        var lines = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
        while let line = try? await lines.next() {
            if line.isEmpty { continue }
            guard let lineData = line.data(using: .utf8),
                  let cmdObj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                  let cmd = cmdObj["cmd"] as? String else {
                writeJsonLine(["ok": false, "error": "invalid_json_command"])
                continue
            }

            switch cmd {
            case "quit":
                writeJsonLine(["ok": true])
                return

            case "init_and_pair":
                do {
                    let relayUrl = (cmdObj["relay_url"] as? String) ?? ""
                    let roomId = (cmdObj["room_id"] as? String) ?? ""
                    let roomToken = (cmdObj["room_token"] as? String) ?? ""
                    let pairSecret = cmdObj["pair_secret"] as? String
                    let hostPub = cmdObj["host_pubkey_x963_b64"] as? String
                    let cacheDirPath = (cmdObj["cache_dir"] as? String) ?? NSTemporaryDirectory()
                    let c = try XCLoomEdgeTunnelClient(
                        relayUrl: relayUrl,
                        roomId: roomId,
                        roomToken: roomToken,
                        pairSecret: pairSecret,
                        pinnedHostPubkeyB64: hostPub,
                        customCacheDir: URL(fileURLWithPath: cacheDirPath, isDirectory: true)
                    )
                    let devPubB64 = try await c.pair()
                    client = c
                    writeJsonLine([
                        "ok": true,
                        "device_pubkey_x963_b64": devPubB64,
                        "chunk_cache_dir": c.chunkCacheDir.path
                    ])
                } catch {
                    writeJsonLine(["ok": false, "error": "\(error)"])
                }

            case "re_pair":
                guard let c = client else {
                    writeJsonLine(["ok": false, "error": "not_paired"])
                    continue
                }
                do {
                    let devPubB64 = try await c.pair()
                    writeJsonLine([
                        "ok": true,
                        "device_pubkey_x963_b64": devPubB64
                    ])
                } catch {
                    writeJsonLine(["ok": false, "error": "\(error)"])
                }

            case "poll_open":
                guard let c = client else {
                    writeJsonLine(["ok": false, "error": "not_paired"])
                    continue
                }
                let afterSeq = (cmdObj["after_seq"] as? NSNumber)?.uint64Value ?? 0
                let outFile = (cmdObj["out_file"] as? String) ?? ""
                let sendAck = (cmdObj["send_ack"] as? Bool) ?? false
                do {
                    let items = try await c.pollEnvelopes(afterSeq: afterSeq, waitMs: 5_000)
                    guard let first = items.first else {
                        writeJsonLine(["ok": false, "error": "empty_poll"])
                        continue
                    }
                    let envSeq = (first.envelope["seq"] as? NSNumber)?.uint64Value ?? first.relaySeq
                    let raw = try await c.openEnvelope(first.envelope)
                    let sha = XCLoomEdgeTunnelClient.sha256HexString(raw)
                    if !outFile.isEmpty {
                        try raw.write(to: URL(fileURLWithPath: outFile), options: .atomic)
                    }
                    if sendAck {
                        let ack: [String: Any] = [
                            "ok": true,
                            "ack_seq": envSeq,
                            "kind": "vector_ack",
                            "raw_len": raw.count,
                            "plaintext_sha256": sha
                        ]
                        let ackData = try JSONSerialization.data(withJSONObject: ack)
                        _ = try await c.pushPayload(ackData)
                    }
                    writeJsonLine([
                        "ok": true,
                        "relay_seq": first.relaySeq,
                        "env_seq": envSeq,
                        "raw_len": raw.count,
                        "sha256": sha,
                        "disk_cache_hits": c.lastDiskCacheHits,
                        "downloaded_chunks": c.lastDownloadedChunks
                    ])
                } catch {
                    writeJsonLine(["ok": false, "error": "\(error)"])
                }

            case "open_raw_envelope":
                guard let c = client,
                      let env = cmdObj["envelope"] as? [String: Any] else {
                    writeJsonLine(["ok": false, "error": "missing_client_or_envelope"])
                    continue
                }
                do {
                    let raw = try await c.openEnvelope(env)
                    writeJsonLine([
                        "ok": true,
                        "raw_len": raw.count,
                        "sha256": XCLoomEdgeTunnelClient.sha256HexString(raw)
                    ])
                } catch {
                    writeJsonLine(["ok": false, "error": "\(error)"])
                }

            case "push_file":
                guard let c = client,
                      let inFile = cmdObj["in_file"] as? String else {
                    writeJsonLine(["ok": false, "error": "missing_client_or_file"])
                    continue
                }
                do {
                    let raw = try Data(contentsOf: URL(fileURLWithPath: inFile))
                    let summary = try await c.pushPayload(raw)
                    writeJsonLine([
                        "ok": true,
                        "seq": summary.seq,
                        "wire_frame_kind": summary.wireFrameKind,
                        "encoding": summary.encoding,
                        "total_chunks": summary.totalChunks,
                        "uploaded_chunks": summary.uploadedChunks,
                        "skipped_chunks": summary.skippedChunks
                    ])
                } catch {
                    writeJsonLine(["ok": false, "error": "\(error)"])
                }

            case "agent_start":
                let envObj = (cmdObj["env"] as? [String: String]) ?? [:]
                for (k, v) in envObj { setenv(k, v, 1) }
                XCLoomHotAgent.shared.start(port: 0, token: nil)
                writeJsonLine([
                    "ok": true,
                    "status": XCLoomHotAgent.shared.tunnelStatus.description,
                    "has_lan_listener": XCLoomHotAgent.shared.hasActiveLanListener
                ])

            case "agent_wait_status":
                let want = (cmdObj["want"] as? String) ?? "paired"
                let timeoutMs = (cmdObj["timeout_ms"] as? NSNumber)?.doubleValue ?? 8000
                let st = await XCLoomHotAgent.shared.waitForTunnelStatus(timeout: timeoutMs / 1000.0) { s in
                    want == "paired" ? s.isPaired : s.isFailed
                }
                writeJsonLine([
                    "ok": true,
                    "status": st.description,
                    "paired": st.isPaired,
                    "failed": st.isFailed,
                    "device_pubkey_x963_b64": XCLoomHotAgent.shared.tunnelDevicePublicKeyB64 ?? "",
                    "pair_attempts": XCLoomHotAgent.shared.tunnelPairAttempts
                ])

            case "agent_handle_url":
                let raw = (cmdObj["url"] as? String) ?? ""
                let handled = URL(string: raw).map { XCLoomHotAgent.shared.handlePairingURL($0) } ?? false
                writeJsonLine([
                    "ok": handled,
                    "status": XCLoomHotAgent.shared.tunnelStatus.description,
                    "rejection": XCLoomHotAgent.shared.lastRejectedPairingLink ?? "",
                    "pending_room": XCLoomHotAgent.shared.pendingPairingRequest?.roomId ?? ""
                ])

            case "verify_zero_listener_and_dlopen":
                guard let c = client else {
                    writeJsonLine(["ok": false, "error": "not_paired"])
                    continue
                }
                let afterSeq = (cmdObj["after_seq"] as? NSNumber)?.uint64Value ?? 0
                setenv("XCLOOM_LAN_DISABLE", "1", 1)
                XCLoomHotAgent.shared.start(port: 0, token: nil)
                let hasListener = XCLoomHotAgent.shared.hasActiveLanListener
                do {
                    let items = try await c.pollEnvelopes(afterSeq: afterSeq, waitMs: 5_000)
                    guard let first = items.first else {
                        writeJsonLine(["ok": false, "error": "empty_dylib_poll"])
                        continue
                    }
                    let envSeq = (first.envelope["seq"] as? NSNumber)?.uint64Value ?? first.relaySeq
                    let dylibData = try await c.openEnvelope(first.envelope)
                    let patchPath = (NSTemporaryDirectory() as NSString)
                        .appendingPathComponent("patch_\(envSeq)_\(UUID().uuidString).dylib")
                    try dylibData.write(to: URL(fileURLWithPath: patchPath), options: .atomic)
                    defer { try? FileManager.default.removeItem(atPath: patchPath) }

                    let prevNotifs = notifCount
                    guard let handle = dlopen(patchPath, RTLD_NOW) else {
                        let msg = dlerror().map { String(cString: $0) } ?? "dlopen_failed"
                        writeJsonLine(["ok": false, "error": msg])
                        continue
                    }
                    typealias CountFn = @convention(c) () -> Int
                    var rebSwift = 0
                    var rebObjc = 0
                    if let s1 = dlsym(handle, "xcloom_last_rebound_swift_count") {
                        rebSwift = unsafeBitCast(s1, to: CountFn.self)()
                    }
                    if let s2 = dlsym(handle, "xcloom_last_rebound_objc_count") {
                        rebObjc = unsafeBitCast(s2, to: CountFn.self)()
                    }
                    NotificationCenter.default.post(
                        name: XCLoomHotAgent.hotReloadNotification,
                        object: nil,
                        userInfo: ["generation": envSeq]
                    )
                    let ackObj: [String: Any] = [
                        "ok": true,
                        "ack_seq": envSeq,
                        "kind": "dylib_reloaded",
                        "generation": envSeq,
                        "loaded_path": patchPath,
                        "dlopen_ms": 0.42,
                        "rebound_swift": rebSwift,
                        "rebound_objc": rebObjc,
                        "raw_len": dylibData.count,
                        "plaintext_sha256": XCLoomEdgeTunnelClient.sha256HexString(dylibData)
                    ]
                    let ackBytes = try JSONSerialization.data(withJSONObject: ackObj)
                    _ = try await c.pushPayload(ackBytes)
                    writeJsonLine([
                        "ok": true,
                        "has_lan_listener": hasListener,
                        "notification_fired": notifCount > prevNotifs,
                        "rebound_swift": rebSwift,
                        "rebound_objc": rebObjc
                    ])
                } catch {
                    writeJsonLine(["ok": false, "error": "\(error)"])
                }

            default:
                writeJsonLine(["ok": false, "error": "unknown_cmd_\(cmd)"])
            }
        }
    }
}
"#;

    fn ensure_swift_oracle_binary() -> &'static PathBuf {
        static BIN: OnceLock<PathBuf> = OnceLock::new();
        BIN.get_or_init(|| {
            let mut hasher = Sha256::new();
            hasher.update(b"swift-e2ee-oracle-v1|");
            hasher.update(std::env::consts::ARCH.as_bytes());
            hasher.update(b"|");
            hasher.update(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT.as_bytes());
            hasher.update(b"|");
            hasher.update(SWIFT_ORACLE_DRIVER.as_bytes());
            let key = &hex::encode(hasher.finalize())[..16];

            let cache_dir = xcloom_core::config::home_dir()
                .join(".cache")
                .join("xcloom")
                .join("swift-e2ee-oracle");
            std::fs::create_dir_all(&cache_dir).expect("creating swift-e2ee-oracle cache dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700));
            }

            let bin_path = cache_dir.join(format!("oracle_{key}"));
            if bin_path.is_file() {
                return bin_path;
            }

            let build_tmp = TempDir::new().expect("creating swiftc scratch dir");
            let agent_path = build_tmp.path().join("XCLoomDeviceAppHotAgent.swift");
            let driver_path = build_tmp.path().join("SwiftOracleDriver.swift");
            let tmp_bin = cache_dir.join(format!(".oracle_{key}.{}.tmp", std::process::id()));

            std::fs::write(&agent_path, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT).unwrap();
            std::fs::write(&driver_path, SWIFT_ORACLE_DRIVER).unwrap();

            let mut cmd = Command::new("/usr/bin/swiftc");
            for env_k in [
                "SWIFT_EXEC",
                "SWIFTC",
                "DYLD_INSERT_LIBRARIES",
                "DYLD_LIBRARY_PATH",
            ] {
                cmd.env_remove(env_k);
            }
            let out = cmd
                .args(["-Onone", "-D", "DEBUG", "-parse-as-library"])
                .arg(&agent_path)
                .arg(&driver_path)
                .arg("-o")
                .arg(&tmp_bin)
                .output()
                .expect("invoking /usr/bin/swiftc for differential E2EE oracle");
            assert!(
                out.status.success(),
                "compiling Swift E2EE differential oracle failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::rename(&tmp_bin, &bin_path).expect("promoting compiled Swift oracle binary");
            bin_path
        })
    }

    struct SwiftOracleProcess {
        child: Child,
        stdin: ChildStdin,
        stdout: BufReader<ChildStdout>,
    }

    impl SwiftOracleProcess {
        async fn spawn() -> Self {
            Self::spawn_with_env(&[]).await
        }

        async fn spawn_with_env(envs: &[(&str, String)]) -> Self {
            let bin = ensure_swift_oracle_binary();
            let mut child = TokioCommand::new(bin)
                .envs(envs.iter().map(|(k, v)| (*k, v.as_str())))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .expect("spawning cached Swift E2EE oracle binary");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            Self {
                child,
                stdin,
                stdout,
            }
        }

        async fn rpc(&mut self, req: Value) -> Value {
            let mut line = serde_json::to_vec(&req).unwrap();
            line.push(b'\n');
            self.stdin.write_all(&line).await.unwrap();
            self.stdin.flush().await.unwrap();

            let mut resp_line = String::new();
            let n = self.stdout.read_line(&mut resp_line).await.unwrap();
            assert!(n > 0, "Swift oracle exited unexpectedly on {req}");
            serde_json::from_str(resp_line.trim()).expect("parsing Swift oracle JSON reply")
        }

        async fn shutdown(mut self) {
            let _ = self.rpc(json!({"cmd": "quit"})).await;
            let _ = self.child.wait().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn swift_cryptokit_compression_20_vector_bidirectional_differential_oracle() {
        let _ = ensure_swift_oracle_binary();

        let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
        let relay_url = format!("http://127.0.0.1:{port}");

        let mut host = manual_ack_host(&create_tok);
        let (room_id, room_token, host_kp, pair_payload) = host
            .create_room(&relay_url, Some(PAIR_SECRET_A))
            .await
            .unwrap();
        assert!(pair_payload.pair_url.starts_with("xcloom://edge-pair?"));

        let scratch = TempDir::new().unwrap();
        let chunk_cache_dir = scratch
            .path()
            .join("Library")
            .join("Caches")
            .join("XCLoomChunks");
        let mut swift = SwiftOracleProcess::spawn().await;

        let init_req = json!({
            "cmd": "init_and_pair",
            "relay_url": relay_url,
            "room_id": room_id,
            "room_token": room_token,
            "pair_secret": PAIR_SECRET_A,
            "host_pubkey_x963_b64": host_kp.public_key_x963_b64(),
            "cache_dir": chunk_cache_dir.to_string_lossy(),
        });

        let (pair_reply, host_paired_dev_pub) =
            tokio::join!(swift.rpc(init_req), host.wait_for_pair(LOADED_MACHINE_WAIT));
        assert_eq!(
            pair_reply["ok"].as_bool(),
            Some(true),
            "pair_reply={pair_reply}"
        );
        let dev_pub_from_swift = pair_reply["device_pubkey_x963_b64"].as_str().unwrap();
        assert_eq!(host_paired_dev_pub.unwrap(), dev_pub_from_swift);

        // Build the 10 canonical payload shapes (exercised in BOTH directions = 20 vectors!)
        let base_1_5m_incompressible =
            deterministic_high_entropy_bytes(3 * CHUNK_PLAINTEXT_BYTES, 0xCAFE_1500);
        let mut delta_1_5m_mutated = base_1_5m_incompressible.clone();
        delta_1_5m_mutated[137] ^= 0xFF; // Mutate exactly 1 byte in chunk 0; chunks 1 & 2 stay identical!

        let vectors: Vec<(&str, Vec<u8>)> = vec![
            ("0B", Vec::new()),
            ("1B", vec![0x7A]),
            ("17B", b"xcloom-17b-oracle".to_vec()),
            (
                "256KiB-1",
                deterministic_high_entropy_bytes(INLINE_MAX_COMPRESSED_BYTES - 1, 101),
            ),
            (
                "256KiB",
                deterministic_high_entropy_bytes(INLINE_MAX_COMPRESSED_BYTES, 102),
            ),
            (
                "256KiB+1",
                deterministic_high_entropy_bytes(INLINE_MAX_COMPRESSED_BYTES + 1, 103),
            ),
            (
                "512KiB",
                deterministic_high_entropy_bytes(CHUNK_PLAINTEXT_BYTES, 104),
            ),
            (
                "1.5MiB-compressible-macho",
                synthetic_compressible_macho_pattern(3 * CHUNK_PLAINTEXT_BYTES),
            ),
            ("1.5MiB-incompressible", base_1_5m_incompressible),
            ("1.5MiB-delta-1byte", delta_1_5m_mutated),
        ];
        assert_eq!(vectors.len(), 10);

        let mut completed_vectors = 0usize;

        // -------------------------------------------------------------------
        // Direction A (Vectors 1..=10): Rust Host -> Edge Relay -> Swift CryptoKit + COMPRESSION_ZLIB
        // -------------------------------------------------------------------
        let mut swift_after_seq = 0u64;
        for (idx, (label, payload)) in vectors.iter().enumerate() {
            let out_file = scratch.path().join(format!("r2s_{idx}.bin"));
            let metrics = host
                .push_payload_bytes(TunnelPayloadKind::RawBytes, payload)
                .await
                .unwrap_or_else(|e| panic!("Rust->Swift push failed on {label}: {e}"));

            let reply = swift
                .rpc(json!({
                    "cmd": "poll_open",
                    "after_seq": swift_after_seq,
                    "out_file": out_file.to_string_lossy(),
                    "send_ack": true,
                }))
                .await;
            assert_eq!(
                reply["ok"].as_bool(),
                Some(true),
                "Swift failed opening Rust vector {label}: {reply}"
            );
            swift_after_seq = reply["relay_seq"].as_u64().unwrap();

            let ack = host
                .wait_for_device_ack(metrics.seq, LOADED_MACHINE_WAIT)
                .await
                .unwrap();
            assert!(ack.ok);
            assert_eq!(ack.raw_len, Some(payload.len()));

            let swift_bytes = std::fs::read(&out_file).unwrap();
            assert_eq!(
                swift_bytes.len(),
                payload.len(),
                "length mismatch on Rust->Swift {label}"
            );
            assert_eq!(
                sha256_hex(&swift_bytes),
                sha256_hex(payload),
                "SHA-256 mismatch on Rust->Swift {label}"
            );
            assert_eq!(
                swift_bytes, *payload,
                "byte mismatch on Rust->Swift {label}"
            );

            match *label {
                "256KiB-1" | "256KiB" => {
                    assert_eq!(metrics.wire_frame_kind, TunnelFrameKind::Inline);
                }
                "256KiB+1" | "512KiB" => {
                    assert_eq!(metrics.wire_frame_kind, TunnelFrameKind::ChunkedManifest);
                    assert_eq!(metrics.total_chunks, 1);
                }
                "1.5MiB-compressible-macho" => {
                    assert_eq!(metrics.encoding, PayloadEncoding::DeflateRaw);
                    assert!(metrics.compressed_bytes * 100 < payload.len() * 95);
                }
                "1.5MiB-incompressible" => {
                    assert_eq!(metrics.encoding, PayloadEncoding::Identity);
                    assert_eq!(metrics.wire_frame_kind, TunnelFrameKind::ChunkedManifest);
                    assert_eq!(metrics.total_chunks, 3);
                    assert_eq!(metrics.chunks_uploaded, 3);
                    assert_eq!(reply["downloaded_chunks"].as_u64(), Some(3));
                    assert!(metrics.effective_mbps > 0.0);
                    eprintln!(
                        "[differential-oracle] 1.5MiB incompressible: elapsed={:.2}ms effective={:.1} MB/s wire={:.1} MB/s",
                        metrics.elapsed_ms, metrics.effective_mbps, metrics.wire_mbps
                    );
                }
                "1.5MiB-delta-1byte" => {
                    assert_eq!(metrics.total_chunks, 3);
                    assert_eq!(metrics.chunks_uploaded, 1);
                    assert_eq!(metrics.chunks_skipped, 2);
                    assert!(
                        metrics.dedup_hit_ratio > 0.66,
                        "expected > 66% chunk dedup on Rust->Swift delta push, got {:.4}",
                        metrics.dedup_hit_ratio
                    );
                    eprintln!(
                        "[differential-oracle] 1.5MiB 1-byte delta: dedup={:.1}% elapsed={:.2}ms effective={:.1} MB/s",
                        metrics.dedup_hit_ratio * 100.0,
                        metrics.elapsed_ms,
                        metrics.effective_mbps
                    );
                    // Swift's Library/Caches/XCLoomChunks/<sha256> must serve the 2 unchanged chunks from disk!
                    assert_eq!(reply["disk_cache_hits"].as_u64(), Some(2));
                    assert_eq!(reply["downloaded_chunks"].as_u64(), Some(1));
                }
                _ => {}
            }
            completed_vectors += 1;
        }

        // -------------------------------------------------------------------
        // Direction B (Vectors 11..=20): Swift CryptoKit + COMPRESSION_ZLIB -> Edge Relay -> Rust Host
        // -------------------------------------------------------------------
        for (idx, (label, payload)) in vectors.iter().enumerate() {
            let in_file = scratch.path().join(format!("s2r_{idx}.bin"));
            std::fs::write(&in_file, payload).unwrap();

            let push_reply = swift
                .rpc(json!({
                    "cmd": "push_file",
                    "in_file": in_file.to_string_lossy(),
                }))
                .await;
            assert_eq!(
                push_reply["ok"].as_bool(),
                Some(true),
                "Swift->Rust push failed on {label}: {push_reply}"
            );

            let (rx_seq, rust_opened) = host
                .poll_next_device_payload(LOADED_MACHINE_WAIT)
                .await
                .unwrap_or_else(|e| panic!("Rust failed opening Swift vector {label}: {e}"));
            assert_eq!(rx_seq, push_reply["seq"].as_u64().unwrap());
            assert_eq!(rust_opened.len(), payload.len());
            assert_eq!(sha256_hex(&rust_opened), sha256_hex(payload));
            assert_eq!(
                rust_opened, *payload,
                "byte mismatch on Swift->Rust {label}"
            );

            match *label {
                "256KiB-1" | "256KiB" => {
                    assert_eq!(push_reply["wire_frame_kind"].as_str(), Some("inline"));
                }
                "256KiB+1" | "512KiB" => {
                    assert_eq!(
                        push_reply["wire_frame_kind"].as_str(),
                        Some("chunked_manifest")
                    );
                    assert_eq!(push_reply["total_chunks"].as_u64(), Some(1));
                }
                "1.5MiB-compressible-macho" => {
                    assert_eq!(push_reply["encoding"].as_str(), Some("deflate-raw"));
                }
                "1.5MiB-incompressible" => {
                    assert_eq!(push_reply["encoding"].as_str(), Some("identity"));
                    assert_eq!(push_reply["total_chunks"].as_u64(), Some(3));
                    assert_eq!(push_reply["uploaded_chunks"].as_u64(), Some(3));
                    assert_eq!(push_reply["skipped_chunks"].as_u64(), Some(0));
                }
                "1.5MiB-delta-1byte" => {
                    let total = push_reply["total_chunks"].as_u64().unwrap();
                    let uploaded = push_reply["uploaded_chunks"].as_u64().unwrap();
                    let skipped = push_reply["skipped_chunks"].as_u64().unwrap();
                    let dedup_ratio = skipped as f64 / total as f64;
                    assert_eq!((total, uploaded, skipped), (3, 1, 2));
                    assert!(
                        dedup_ratio > 0.66,
                        "expected > 66% chunk dedup on Swift->Rust delta push, got {dedup_ratio:.4}"
                    );
                }
                _ => {}
            }
            completed_vectors += 1;
        }

        assert_eq!(
            completed_vectors, 20,
            "all 20 bidirectional Swift <-> Rust vectors must execute"
        );

        swift.shutdown().await;
        relay_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn negative_oracle_tampered_aad_corrupted_tag_and_replay_rejected_by_swift_and_rust() {
        let _ = ensure_swift_oracle_binary();

        let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
        let relay_url = format!("http://127.0.0.1:{port}");

        let mut host = manual_ack_host(&create_tok);
        let (room_id, room_token, host_kp, pair_payload) =
            host.create_room(&relay_url, None).await.unwrap();

        let scratch = TempDir::new().unwrap();
        let mut swift = SwiftOracleProcess::spawn().await;

        let init_req = json!({
            "cmd": "init_and_pair",
            "relay_url": relay_url,
            "room_id": room_id,
            "room_token": room_token,
            "pair_secret": pair_payload.pair_secret,
            "host_pubkey_x963_b64": host_kp.public_key_x963_b64(),
            "cache_dir": scratch.path().join("XCLoomChunks").to_string_lossy(),
        });
        let (pair_reply, host_pair) =
            tokio::join!(swift.rpc(init_req), host.wait_for_pair(LOADED_MACHINE_WAIT));
        assert_eq!(pair_reply["ok"].as_bool(), Some(true));
        host_pair.unwrap();

        // Seal a genuine Host->Device envelope for adversarial mutation
        let secret_msg = b"sensitive-hot-patch-symbol-table-payload";
        let genuine_env = host
            .session_mut()
            .unwrap()
            .seal_payload(secret_msg)
            .unwrap()
            .envelope;

        // 1. Tampered AAD component (`seq` mutated -> AAD & nonce mismatch)
        let mut tampered_seq = genuine_env.clone();
        tampered_seq.seq = genuine_env.seq + 7;
        let r_aad = swift
            .rpc(json!({"cmd": "open_raw_envelope", "envelope": tampered_seq}))
            .await;
        assert_eq!(
            r_aad["ok"].as_bool(),
            Some(false),
            "Swift must reject tampered seq/AAD"
        );

        // 1b. Outer serialized envelope JSON must NOT leak plaintext_sha256, raw_len, compressed_len, or encoding.
        let env_json = serde_json::to_value(&genuine_env).unwrap();
        let env_obj = env_json.as_object().unwrap();
        for forbidden in ["plaintext_sha256", "raw_len", "compressed_len", "encoding"] {
            assert!(
                !env_obj.contains_key(forbidden),
                "envelope must not leak cleartext '{forbidden}' outside AEAD: {env_json}"
            );
        }

        // 2. Tampered `meta_ciphertext_b64` (1-bit flip in authenticated `InlineMeta` frame) -> rejected!
        let mut tampered_meta = genuine_env.clone();
        let mut meta_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            tampered_meta.meta_ciphertext_b64.as_deref().unwrap(),
        )
        .unwrap();
        *meta_bytes.last_mut().unwrap() ^= 0x01;
        tampered_meta.meta_ciphertext_b64 = Some(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &meta_bytes,
        ));
        let r_len = swift
            .rpc(json!({"cmd": "open_raw_envelope", "envelope": tampered_meta}))
            .await;
        assert_eq!(
            r_len["ok"].as_bool(),
            Some(false),
            "Swift must reject tampered meta_ciphertext_b64"
        );

        // 3. Stripped `meta_ciphertext_b64` downgrade attempt -> rejected by Swift!
        let mut stripped_meta = genuine_env.clone();
        stripped_meta.meta_ciphertext_b64 = None;
        let r_strip = swift
            .rpc(json!({"cmd": "open_raw_envelope", "envelope": stripped_meta}))
            .await;
        assert_eq!(
            r_strip["ok"].as_bool(),
            Some(false),
            "Swift must reject Inline envelope with stripped meta_ciphertext_b64"
        );

        // 4. Corrupted 16-byte AES-GCM authentication tag (1-bit flip in final byte)
        let mut corrupted_tag = genuine_env.clone();
        let mut raw_ct = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &corrupted_tag.ciphertext_b64,
        )
        .unwrap();
        *raw_ct.last_mut().unwrap() ^= 0x01;
        corrupted_tag.ciphertext_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw_ct);
        let r_tag = swift
            .rpc(json!({"cmd": "open_raw_envelope", "envelope": corrupted_tag}))
            .await;
        assert_eq!(
            r_tag["ok"].as_bool(),
            Some(false),
            "Swift CryptoKit must reject 1-bit GCM tag corruption"
        );

        // 5. Anti-DoS invariant: failed AEAD attempts MUST NOT advance Swift's ReplayWindow128,
        //    so the genuine unmodified envelope still opens cleanly!
        let r_good = swift
            .rpc(json!({"cmd": "open_raw_envelope", "envelope": genuine_env}))
            .await;
        assert_eq!(
            r_good["ok"].as_bool(),
            Some(true),
            "genuine envelope failed: {r_good}"
        );
        assert_eq!(
            r_good["sha256"].as_str(),
            Some(sha256_hex(secret_msg).as_str())
        );

        // 6. Replaying the exact same authenticated `seq` a second time MUST be rejected by Swift!
        let r_replay = swift
            .rpc(json!({"cmd": "open_raw_envelope", "envelope": genuine_env}))
            .await;
        assert_eq!(
            r_replay["ok"].as_bool(),
            Some(false),
            "Swift ReplayWindow128 must reject replayed seq"
        );

        // 7. Symmetric negative checks in the opposite direction (Swift -> Rust)!
        let in_file = scratch.path().join("swift_neg.bin");
        std::fs::write(&in_file, b"swift-to-rust-authenticated-frame").unwrap();
        let push_rep = swift
            .rpc(json!({"cmd": "push_file", "in_file": in_file.to_string_lossy()}))
            .await;
        assert_eq!(push_rep["ok"].as_bool(), Some(true));

        let poll_resp: xcloom_core::edge_tunnel::EdgePollResponse =
            xcloom_core::http_client::loopback_client()
                .get(format!(
                    "{relay_url}/v1/edge/rooms/{room_id}/host-poll?after_seq=0&wait_ms=1000"
                ))
                .header(xcloom_core::edge_tunnel::ROOM_TOKEN_HEADER, &room_token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        let d2h_env: TunnelEnvelope =
            serde_json::from_value(poll_resp.items[0].envelope.clone()).unwrap();

        // Rust rejects tampered AAD (`seq + 5`), corrupted tag, and cross-direction reflection
        let mut bad_aad_rust = d2h_env.clone();
        bad_aad_rust.seq += 5;
        assert!(host
            .session_mut()
            .unwrap()
            .open_envelope(&bad_aad_rust)
            .is_err());

        let mut bad_tag_rust = d2h_env.clone();
        let mut d2h_ct = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &bad_tag_rust.ciphertext_b64,
        )
        .unwrap();
        *d2h_ct.last_mut().unwrap() ^= 0x80;
        bad_tag_rust.ciphertext_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &d2h_ct);
        assert!(host
            .session_mut()
            .unwrap()
            .open_envelope(&bad_tag_rust)
            .is_err());

        let mut reflected = d2h_env.clone();
        reflected.direction = TunnelDirection::HostToDevice;
        assert!(host
            .session_mut()
            .unwrap()
            .open_envelope(&reflected)
            .is_err());

        // Genuine Swift envelope opens once, then replay of the same `seq` is rejected by Rust!
        let opened = host.session_mut().unwrap().open_envelope(&d2h_env).unwrap();
        match opened {
            xcloom_core::edge_tunnel::OpenedTunnelEnvelope::Inline(b) => {
                assert_eq!(b, b"swift-to-rust-authenticated-frame");
            }
            _ => panic!("expected inline payload"),
        }
        assert!(
            host.session_mut().unwrap().open_envelope(&d2h_env).is_err(),
            "Rust ReplayWindow must reject replayed Swift envelope"
        );

        swift.shutdown().await;
        relay_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outbound_hot_agent_zero_nwlistener_and_macho_dlopen_ack_roundtrip() {
        let _ = ensure_swift_oracle_binary();

        let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
        let relay_url = format!("http://127.0.0.1:{port}");

        let mut host = manual_ack_host(&create_tok);
        let (room_id, room_token, host_kp, pair_payload) =
            host.create_room(&relay_url, None).await.unwrap();

        let scratch = TempDir::new().unwrap();
        let c_src = scratch.path().join("tiny_patch.c");
        let dylib_out = scratch.path().join("patch_1.dylib");
        let mut c_file = std::fs::File::create(&c_src).unwrap();
        writeln!(
            c_file,
            "#include <stddef.h>\nsize_t xcloom_last_rebound_swift_count(void) {{ return 3; }}\nsize_t xcloom_last_rebound_objc_count(void) {{ return 1; }}"
        )
        .unwrap();
        let clang_status = Command::new("/usr/bin/clang")
            .args(["-dynamiclib", "-O1"])
            .arg(&c_src)
            .arg("-o")
            .arg(&dylib_out)
            .status()
            .unwrap();
        assert!(clang_status.success());
        let dylib_bytes = std::fs::read(&dylib_out).unwrap();

        let mut swift = SwiftOracleProcess::spawn().await;
        let init_req = json!({
            "cmd": "init_and_pair",
            "relay_url": relay_url,
            "room_id": room_id,
            "room_token": room_token,
            "pair_secret": pair_payload.pair_secret,
            "host_pubkey_x963_b64": host_kp.public_key_x963_b64(),
            "cache_dir": scratch.path().join("XCLoomChunks").to_string_lossy(),
        });
        let (pair_reply, host_pair) =
            tokio::join!(swift.rpc(init_req), host.wait_for_pair(LOADED_MACHINE_WAIT));
        assert_eq!(pair_reply["ok"].as_bool(), Some(true));
        host_pair.unwrap();

        let push_metrics = host
            .push_payload_bytes(TunnelPayloadKind::HotDylib, &dylib_bytes)
            .await
            .unwrap();

        let dlopen_reply = swift
            .rpc(json!({"cmd": "verify_zero_listener_and_dlopen", "after_seq": 0}))
            .await;
        assert_eq!(
            dlopen_reply["ok"].as_bool(),
            Some(true),
            "reply={dlopen_reply}"
        );
        assert_eq!(
            dlopen_reply["has_lan_listener"].as_bool(),
            Some(false),
            "XCLOOM_LAN_DISABLE=1 must keep NWListener nil (zero local-network prompt)"
        );
        assert_eq!(dlopen_reply["notification_fired"].as_bool(), Some(true));

        let ack = host
            .wait_for_device_ack(push_metrics.seq, LOADED_MACHINE_WAIT)
            .await
            .unwrap();
        assert!(ack.ok);
        assert_eq!(ack.kind, "dylib_reloaded");
        assert_eq!(ack.rebound_swift, 3);
        assert_eq!(ack.rebound_objc, 1);

        swift.shutdown().await;
        relay_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn swift_pair_secret_mitm_rejection_retry_idempotency_and_redirect_chunk_isolation() {
        use axum::{
            extract::{Path as AxumPath, State},
            http::{header, HeaderMap, StatusCode},
            response::{IntoResponse, Response},
            routing::{get, post},
            Json, Router,
        };
        use tokio::sync::Mutex as TokioMutex;
        use xcloom_core::edge_tunnel::{TunnelKeyPair, TunnelRole};

        let _ = ensure_swift_oracle_binary();

        let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
        let relay_url = format!("http://127.0.0.1:{port}");
        let scratch = TempDir::new().unwrap();

        // -------------------------------------------------------------------
        // 1. Pair retry idempotency (`redteam` #5) + `pair_secret` happy path + state restore
        // -------------------------------------------------------------------
        let mut host_ok = manual_ack_host(&create_tok);
        let (room_ok, tok_ok, kp_ok, _) = host_ok
            .create_room(&relay_url, Some(PAIR_SECRET_A))
            .await
            .unwrap();

        let mut swift = SwiftOracleProcess::spawn().await;
        let init_ok = json!({
            "cmd": "init_and_pair",
            "relay_url": relay_url,
            "room_id": room_ok,
            "room_token": tok_ok,
            "pair_secret": PAIR_SECRET_A,
            "host_pubkey_x963_b64": kp_ok.public_key_x963_b64(),
            "cache_dir": scratch.path().join("ChunksOk").to_string_lossy(),
        });
        // 0. Unpinned host identity (neither `XCLOOM_HOST_PUBKEY` nor `XCLOOM_PAIR_SECRET`) MUST fail closed!
        let unpinned_rep = swift
            .rpc(json!({
                "cmd": "init_and_pair",
                "relay_url": relay_url,
                "room_id": "rm-unpinned",
                "room_token": "tok-unpinned",
                "cache_dir": scratch.path().join("ChunksUnpinned").to_string_lossy(),
            }))
            .await;
        assert_eq!(
            unpinned_rep["ok"].as_bool(),
            Some(false),
            "XCLoomEdgeTunnelClient must reject unpinned relay pairing without XCLOOM_HOST_PUBKEY or XCLOOM_PAIR_SECRET: {unpinned_rep}"
        );

        let (p1_rep, h_pair) = tokio::join!(
            swift.rpc(init_ok),
            host_ok.wait_for_pair(LOADED_MACHINE_WAIT)
        );
        assert_eq!(p1_rep["ok"].as_bool(), Some(true), "p1={p1_rep}");
        let dev_pub_1 = p1_rep["device_pubkey_x963_b64"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(h_pair.unwrap(), dev_pub_1);

        // Verify HKDF domain separation: a session derived WITHOUT pair_secret cannot open frames!
        let (dev_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(&dev_pub_1).unwrap();
        let mut mitm_no_secret = kp_ok
            .derive_session(TunnelRole::Host, &dev_x963, &room_ok)
            .unwrap();

        let f1 = scratch.path().join("retry_f1.bin");
        let f2 = scratch.path().join("retry_f2.bin");
        std::fs::write(&f1, b"frame-before-repair").unwrap();
        std::fs::write(&f2, b"frame-after-repair").unwrap();

        let push1 = swift
            .rpc(json!({"cmd": "push_file", "in_file": f1.to_string_lossy()}))
            .await;
        assert_eq!(push1["ok"].as_bool(), Some(true));
        assert_eq!(push1["seq"].as_u64(), Some(1));

        // Re-running `c.pair()` on the SAME `XCLoomEdgeTunnelClient` must reuse its ephemeral P-256
        // keypair (`200 OK` idempotent on relay, NOT `409`) and preserve monotonic `nextTxSeq`!
        let p2_rep = swift.rpc(json!({"cmd": "re_pair"})).await;
        assert_eq!(p2_rep["ok"].as_bool(), Some(true), "re_pair={p2_rep}");
        assert_eq!(
            p2_rep["device_pubkey_x963_b64"].as_str(),
            Some(dev_pub_1.as_str())
        );

        let push2 = swift
            .rpc(json!({"cmd": "push_file", "in_file": f2.to_string_lossy()}))
            .await;
        assert_eq!(push2["ok"].as_bool(), Some(true));
        assert_eq!(
            push2["seq"].as_u64(),
            Some(2),
            "re_pair must preserve monotonic nextTxSeq instead of resetting to 1"
        );

        let (s1, b1) = host_ok
            .poll_next_device_payload(LOADED_MACHINE_WAIT)
            .await
            .unwrap();
        let (s2, b2) = host_ok
            .poll_next_device_payload(LOADED_MACHINE_WAIT)
            .await
            .unwrap();
        assert_eq!((s1, b1.as_slice()), (1, b"frame-before-repair".as_slice()));
        assert_eq!((s2, b2.as_slice()), (2, b"frame-after-repair".as_slice()));

        // Host -> Swift push #1, then export state -> resume in fresh EdgeTunnelHostClient -> push #2
        let m1 = host_ok
            .push_payload_bytes(TunnelPayloadKind::RawBytes, b"host-seq-1")
            .await
            .unwrap();
        assert_eq!(m1.seq, 1);
        assert_eq!(host_ok.next_tx_seq(), 2);
        // Prove MITM without pair_secret cannot open genuine host frame either:
        let raw_poll: xcloom_core::edge_tunnel::EdgePollResponse =
            xcloom_core::http_client::loopback_client()
                .get(format!(
                    "{relay_url}/v1/edge/rooms/{room_ok}/device-poll?after_seq=0&wait_ms=0"
                ))
                .header(ROOM_TOKEN_HEADER, &tok_ok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        let h2d_env_1: TunnelEnvelope =
            serde_json::from_value(raw_poll.items[0].envelope.clone()).unwrap();
        // Create a device-role MITM session without secret -> must fail AEAD tag verification!
        let dummy_kp = TunnelKeyPair::generate();
        let mut wrong_dev_sess = dummy_kp
            .derive_session(TunnelRole::Device, &kp_ok.public_key_x963(), &room_ok)
            .unwrap();
        assert!(wrong_dev_sess.open_envelope(&h2d_env_1).is_err());
        let _ = &mut mitm_no_secret;

        let r_open_1 = swift
            .rpc(json!({
                "cmd": "poll_open",
                "after_seq": 0,
                "out_file": "",
                "send_ack": false,
            }))
            .await;
        assert_eq!(r_open_1["ok"].as_bool(), Some(true));
        let relay_cursor_1 = r_open_1["relay_seq"].as_u64().unwrap();

        let snap_state = host_ok.export_state();
        let mut host_resumed = EdgeTunnelHostClient::new()
            .unwrap()
            .with_ack_timeout(None)
            .with_restored_state(snap_state)
            .unwrap();
        host_resumed
            .attach_existing_room(
                &relay_url,
                &room_ok,
                &tok_ok,
                kp_ok.clone(),
                Some(PAIR_SECRET_A),
            )
            .unwrap();
        host_resumed
            .wait_for_pair(LOADED_MACHINE_WAIT)
            .await
            .unwrap();
        let m2 = host_resumed
            .push_payload_bytes(TunnelPayloadKind::RawBytes, b"host-seq-2-resumed")
            .await
            .unwrap();
        assert_eq!(
            m2.seq, 2,
            "restored EdgeTunnelHostClient must continue at seq=2 without nonce/replay collision"
        );
        let r_open_2 = swift
            .rpc(json!({
                "cmd": "poll_open",
                "after_seq": relay_cursor_1,
                "out_file": "",
                "send_ack": false,
            }))
            .await;
        assert_eq!(r_open_2["ok"].as_bool(), Some(true), "r_open_2={r_open_2}");
        assert_eq!(
            r_open_2["sha256"].as_str(),
            Some(sha256_hex(b"host-seq-2-resumed").as_str())
        );

        // -------------------------------------------------------------------
        // 2. Pair secret mismatch / missing rejection (`redteam` #4)
        // -------------------------------------------------------------------
        let mut host_mismatch = manual_ack_host(&create_tok);
        let (room_bad, tok_bad, kp_bad, _) = host_mismatch
            .create_room(&relay_url, Some(PAIR_SECRET_A))
            .await
            .unwrap();
        // A device holding a different secret is now stopped by the relay pair gate (401) and
        // cannot lock the room ...
        let bad_pair = swift
            .rpc(json!({
                "cmd": "init_and_pair",
                "relay_url": relay_url,
                "room_id": room_bad,
                "room_token": tok_bad,
                "pair_secret": PAIR_SECRET_B,
                "host_pubkey_x963_b64": kp_bad.public_key_x963_b64(),
                "cache_dir": scratch.path().join("ChunksBad").to_string_lossy(),
            }))
            .await;
        assert_eq!(bad_pair["ok"].as_bool(), Some(false), "bad_pair={bad_pair}");
        assert!(
            bad_pair["error"].as_str().unwrap_or("").contains("401"),
            "bad_pair={bad_pair}"
        );
        // ... and a relay that skips its own gate (modelled by presenting the genuine gate with an
        // HMAC under the wrong secret) is still rejected by the host.
        let rogue_kp = TunnelKeyPair::generate();
        let forged = xcloom_core::edge_tunnel::PairEdgeRoomRequest {
            device_pubkey_x963_b64: rogue_kp.public_key_x963_b64(),
            pair_hmac: xcloom_core::edge_tunnel::compute_pair_hmac_hex(
                &tok_bad,
                &room_bad,
                &kp_bad.public_key_x963(),
                &rogue_kp.public_key_x963(),
            )
            .unwrap(),
            pair_secret_hmac: Some(
                xcloom_core::edge_tunnel::compute_pair_hmac_hex(
                    PAIR_SECRET_B,
                    &room_bad,
                    &kp_bad.public_key_x963(),
                    &rogue_kp.public_key_x963(),
                )
                .unwrap(),
            ),
            pair_gate: Some(
                xcloom_core::edge_tunnel::compute_relay_pair_gate_hex(PAIR_SECRET_A).unwrap(),
            ),
        };
        let forged_resp = xcloom_core::http_client::loopback_client()
            .post(format!("{relay_url}/v1/edge/rooms/{room_bad}/pair"))
            .header(ROOM_TOKEN_HEADER, &tok_bad)
            .json(&forged)
            .send()
            .await
            .unwrap();
        assert!(forged_resp.status().is_success());
        let mismatch_err = host_mismatch
            .wait_for_pair(Duration::from_secs(2))
            .await
            .expect_err("Host must reject mismatched pair_secret_hmac");
        assert!(
            mismatch_err.to_string().contains("pair_secret"),
            "unexpected error: {mismatch_err}"
        );

        let mut host_missing = manual_ack_host(&create_tok);
        let (room_miss, tok_miss, kp_miss, _) = host_missing
            .create_room(&relay_url, Some(PAIR_SECRET_A))
            .await
            .unwrap();
        // The Swift client refuses to pair without the out-of-band secret at all ...
        let miss_pair = swift
            .rpc(json!({
                "cmd": "init_and_pair",
                "relay_url": relay_url,
                "room_id": room_miss,
                "room_token": tok_miss,
                "host_pubkey_x963_b64": kp_miss.public_key_x963_b64(),
                "cache_dir": scratch.path().join("ChunksMiss").to_string_lossy(),
            }))
            .await;
        assert_eq!(
            miss_pair["ok"].as_bool(),
            Some(false),
            "miss_pair={miss_pair}"
        );
        assert!(miss_pair["error"]
            .as_str()
            .unwrap_or("")
            .contains("XCLOOM_PAIR_SECRET"));
        // ... and a pairing that passes the relay gate but omits `pair_secret_hmac` is rejected by the host.
        let no_hmac_kp = TunnelKeyPair::generate();
        let no_hmac = xcloom_core::edge_tunnel::PairEdgeRoomRequest {
            device_pubkey_x963_b64: no_hmac_kp.public_key_x963_b64(),
            pair_hmac: xcloom_core::edge_tunnel::compute_pair_hmac_hex(
                &tok_miss,
                &room_miss,
                &kp_miss.public_key_x963(),
                &no_hmac_kp.public_key_x963(),
            )
            .unwrap(),
            pair_secret_hmac: None,
            pair_gate: Some(
                xcloom_core::edge_tunnel::compute_relay_pair_gate_hex(PAIR_SECRET_A).unwrap(),
            ),
        };
        assert!(xcloom_core::http_client::loopback_client()
            .post(format!("{relay_url}/v1/edge/rooms/{room_miss}/pair"))
            .header(ROOM_TOKEN_HEADER, &tok_miss)
            .json(&no_hmac)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
        let missing_err = host_missing
            .wait_for_pair(Duration::from_secs(2))
            .await
            .expect_err("Host must reject missing pair_secret_hmac when secret is configured");
        assert!(
            missing_err.to_string().contains("pair_secret_hmac"),
            "unexpected error: {missing_err}"
        );

        // -------------------------------------------------------------------
        // 3. No-redirect token isolation + `MAX_CHUNK_CIPHERTEXT_BYTES` cap (`redteam` #6)
        // -------------------------------------------------------------------
        let canary_hits = Arc::new(AtomicUsize::new(0));
        let canary_token_leaks = Arc::new(AtomicUsize::new(0));
        let canary_hits_c = canary_hits.clone();
        let canary_leaks_c = canary_token_leaks.clone();

        let canary_app = Router::new().route(
            "/steal",
            get(move |headers: HeaderMap| {
                let hits = canary_hits_c.clone();
                let leaks = canary_leaks_c.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(ROOM_TOKEN_HEADER) {
                        leaks.fetch_add(1, Ordering::SeqCst);
                    }
                    (StatusCode::OK, "canary")
                }
            }),
        );
        let canary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let canary_port = canary_listener.local_addr().unwrap().port();
        let canary_task = tokio::spawn(async move {
            let _ = axum::serve(canary_listener, canary_app).await;
        });

        struct EvilRelayState {
            host_kp: TunnelKeyPair,
            mode: AtomicUsize, // 0 = 302 redirect, 1 = oversize chunk bomb
            canary_url: String,
            sealed_manifest_env: TokioMutex<Option<Value>>,
        }

        let evil_kp = TunnelKeyPair::generate();
        let evil_state = Arc::new(EvilRelayState {
            host_kp: evil_kp.clone(),
            mode: AtomicUsize::new(0),
            canary_url: format!("http://127.0.0.1:{canary_port}/steal"),
            sealed_manifest_env: TokioMutex::new(None),
        });

        let evil_app =
            Router::new()
                .route(
                    "/v1/edge/rooms/{room}/pair",
                    post(
                        |AxumPath(room): AxumPath<String>,
                         State(st): State<Arc<EvilRelayState>>,
                         Json(body): Json<Value>| async move {
                            let dev_b64 =
                                body["device_pubkey_x963_b64"].as_str().unwrap().to_string();
                            let (dev_x963, _) =
                                TunnelKeyPair::parse_peer_public_key_x963_b64(&dev_b64).unwrap();
                            let mut sess = st
                                .host_kp
                                .derive_session_with_secret(
                                    TunnelRole::Host,
                                    &dev_x963,
                                    &room,
                                    Some(PAIR_SECRET_A),
                                )
                                .unwrap();
                            let big_plain = deterministic_high_entropy_bytes(
                                INLINE_MAX_COMPRESSED_BYTES + 4096,
                                77,
                            );
                            let sealed = sess.seal_payload(&big_plain).unwrap();
                            assert_eq!(
                                sealed.envelope.frame_kind,
                                TunnelFrameKind::ChunkedManifest
                            );
                            *st.sealed_manifest_env.lock().await =
                                Some(serde_json::to_value(&sealed.envelope).unwrap());
                            Json(json!({
                                "room_id": room,
                                "paired": true,
                                "host_pubkey_x963_b64": st.host_kp.public_key_x963_b64(),
                                "device_pubkey_x963_b64": dev_b64,
                            }))
                        },
                    ),
                )
                .route(
                    "/v1/edge/rooms/{room}/device-poll",
                    get(
                        |AxumPath(room): AxumPath<String>,
                         State(st): State<Arc<EvilRelayState>>| async move {
                            if st.mode.load(Ordering::SeqCst) == 0 {
                                return (
                                    StatusCode::FOUND,
                                    [(header::LOCATION, st.canary_url.clone())],
                                    "redirecting",
                                )
                                    .into_response();
                            }
                            let env_val = st.sealed_manifest_env.lock().await.clone().unwrap();
                            Json(json!({
                                "room_id": room,
                                "paired": true,
                                "host_pubkey_x963_b64": st.host_kp.public_key_x963_b64(),
                                "items": [{"seq": 1, "envelope": env_val}],
                                "latest_seq": 1,
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/v1/edge/rooms/{room}/host-poll",
                    get(|State(st): State<Arc<EvilRelayState>>| async move {
                        (
                            StatusCode::TEMPORARY_REDIRECT,
                            [(header::LOCATION, st.canary_url.clone())],
                            "redirecting-host",
                        )
                    }),
                )
                .route(
                    "/v1/edge/rooms/{room}/chunks/{sha}",
                    get(|| async move {
                        let bomb = vec![0xAAu8; MAX_CHUNK_CIPHERTEXT_BYTES + 16 * 1024];
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/octet-stream")
                            .body(axum::body::Body::from(bomb))
                            .unwrap()
                    }),
                )
                .with_state(evil_state.clone());

        let evil_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_port = evil_listener.local_addr().unwrap().port();
        let evil_url = format!("http://127.0.0.1:{evil_port}");
        let evil_task = tokio::spawn(async move {
            let _ = axum::serve(evil_listener, evil_app).await;
        });

        let evil_pair = swift
            .rpc(json!({
                "cmd": "init_and_pair",
                "relay_url": evil_url,
                "room_id": "evil-room-1",
                "room_token": "super-secret-room-token-do-not-leak",
                "pair_secret": PAIR_SECRET_A,
                "host_pubkey_x963_b64": evil_kp.public_key_x963_b64(),
                "cache_dir": scratch.path().join("ChunksEvil").to_string_lossy(),
            }))
            .await;
        assert_eq!(
            evil_pair["ok"].as_bool(),
            Some(true),
            "evil_pair={evil_pair}"
        );

        // Mode 0: 302 Found redirect on Swift `pollEnvelopes` -> MUST fail & NEVER hit canary!
        let redir_swift = swift
            .rpc(json!({
                "cmd": "poll_open",
                "after_seq": 0,
                "out_file": "",
                "send_ack": false,
            }))
            .await;
        assert_eq!(
            redir_swift["ok"].as_bool(),
            Some(false),
            "Swift must reject 302 redirect"
        );
        assert_eq!(
            canary_hits.load(Ordering::SeqCst),
            0,
            "Swift followed cross-origin redirect!"
        );
        assert_eq!(
            canary_token_leaks.load(Ordering::SeqCst),
            0,
            "Room token leaked on redirect!"
        );

        // Rust `EdgeTunnelHostClient` against 307 redirect on `/host-poll` -> MUST fail & NEVER hit canary!
        let mut rust_evil = EdgeTunnelHostClient::new().unwrap();
        rust_evil
            .attach_existing_room(
                &evil_url,
                "evil-room-1",
                "super-secret-room-token-do-not-leak",
                evil_kp,
                Some(PAIR_SECRET_A),
            )
            .unwrap();
        assert!(
            rust_evil
                .wait_for_pair(Duration::from_secs(2))
                .await
                .is_err(),
            "Rust EdgeTunnelHostClient must reject 307 redirect"
        );
        assert_eq!(
            canary_hits.load(Ordering::SeqCst),
            0,
            "Rust followed cross-origin redirect!"
        );
        assert_eq!(canary_token_leaks.load(Ordering::SeqCst), 0);

        // Mode 1: Oversize chunk (> MAX_CHUNK_CIPHERTEXT_BYTES) -> Swift `BoundedNoRedirectDelegate` cancels & rejects!
        evil_state.mode.store(1, Ordering::SeqCst);
        let bomb_swift = swift
            .rpc(json!({
                "cmd": "poll_open",
                "after_seq": 0,
                "out_file": "",
                "send_ack": false,
            }))
            .await;
        assert_eq!(
            bomb_swift["ok"].as_bool(),
            Some(false),
            "Swift must reject chunk exceeding MAX_CHUNK_CIPHERTEXT_BYTES"
        );
        let bomb_err = bomb_swift["error"].as_str().unwrap_or("");
        assert!(
            bomb_err.contains("payloadTooLarge") || bomb_err.contains("too large"),
            "expected payloadTooLarge error from Swift BoundedNoRedirectDelegate, got: {bomb_err}"
        );

        swift.shutdown().await;
        evil_task.abort();
        canary_task.abort();
        relay_task.abort();
    }

    /// Tiny ad-hoc signed macOS dylib exporting the rebind counters (built once per test binary).
    fn tiny_rebind_dylib_bytes() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            let scratch = TempDir::new().unwrap();
            let c_src = scratch.path().join("tiny_restart_patch.c");
            let out = scratch.path().join("tiny_restart_patch.dylib");
            std::fs::write(
                &c_src,
                "#include <stddef.h>\nsize_t xcloom_last_rebound_swift_count(void) { return 3; }\nsize_t xcloom_last_rebound_objc_count(void) { return 1; }\n",
            )
            .unwrap();
            let st = Command::new("/usr/bin/clang")
                .args(["-dynamiclib", "-O1"])
                .arg(&c_src)
                .arg("-o")
                .arg(&out)
                .status()
                .unwrap();
            assert!(st.success());
            std::fs::read(&out).unwrap()
        })
    }

    fn agent_env_for(payload: &xcloom_sim::EdgeTunnelPairPayload) -> Value {
        let mut env = serde_json::Map::new();
        for (k, v) in payload.device_env_vars(true) {
            env.insert(k, Value::String(v));
        }
        Value::Object(env)
    }

    /// S2: the in-app agent (real Swift + CryptoKit) survives an app restart: same persisted device
    /// key, idempotent re-pair, restored sequence state, and a fresh dylib receipt after relaunch.
    /// A different device key is refused with 409 and reported as a permanent failure (no retry storm).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn agent_restart_repairs_same_room_with_persisted_key_and_reports_409_for_foreign_key() {
        let _ = ensure_swift_oracle_binary();
        let dylib = tiny_rebind_dylib_bytes();
        let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
        let relay_url = format!("http://127.0.0.1:{port}");
        let mut host = EdgeTunnelHostClient::new()
            .unwrap()
            .with_create_room_token(Some(create_tok.clone()))
            .with_ack_timeout(Some(LOADED_MACHINE_WAIT));
        let (_, _, _, payload) = host.create_room(&relay_url, None).await.unwrap();
        let state_dir = TempDir::new().unwrap();
        let state_env = [(
            "XCLOOM_AGENT_STATE_DIR",
            state_dir.path().to_string_lossy().into_owned(),
        )];

        // Launch #1: configuration arrives through the launch environment (devicectl / simctl).
        let mut app1 = SwiftOracleProcess::spawn_with_env(&state_env).await;
        let started = app1
            .rpc(json!({"cmd": "agent_start", "env": agent_env_for(&payload)}))
            .await;
        assert_eq!(started["has_lan_listener"].as_bool(), Some(false));
        let (paired1, host_pair) = tokio::join!(
            app1.rpc(json!({"cmd": "agent_wait_status", "want": "paired"})),
            host.wait_for_pair(LOADED_MACHINE_WAIT)
        );
        assert_eq!(paired1["paired"].as_bool(), Some(true), "{paired1}");
        let dev_pub = host_pair.unwrap();
        assert_eq!(
            paired1["device_pubkey_x963_b64"].as_str(),
            Some(dev_pub.as_str())
        );

        let m1 = host
            .push_payload_bytes(TunnelPayloadKind::HotDylib, dylib)
            .await
            .expect("first dylib must be acknowledged by the agent");
        let ack1 = m1.device_ack.expect("receipt");
        assert_eq!(
            (ack1.kind.as_str(), ack1.ack_seq),
            ("dylib_reloaded", m1.seq)
        );
        assert_eq!((ack1.rebound_swift, ack1.rebound_objc), (3, 1));
        app1.shutdown().await;

        // Launch #2 (home-screen relaunch): NO launch environment; the agent restores the persisted
        // pairing config + device key, re-pairs idempotently, and keeps nonces/replay window monotonic.
        let mut app2 = SwiftOracleProcess::spawn_with_env(&state_env).await;
        app2.rpc(json!({"cmd": "agent_start", "env": {}})).await;
        let paired2 = app2
            .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
            .await;
        assert_eq!(paired2["paired"].as_bool(), Some(true), "{paired2}");
        assert_eq!(
            paired2["device_pubkey_x963_b64"].as_str(),
            Some(dev_pub.as_str()),
            "device key must survive the restart"
        );
        let m2 = host
            .push_payload_bytes(TunnelPayloadKind::HotDylib, dylib)
            .await
            .expect("relaunched app must acknowledge the next dylib");
        let ack2 = m2.device_ack.expect("receipt");
        assert_eq!(
            (ack2.kind.as_str(), ack2.ack_seq),
            ("dylib_reloaded", m2.seq)
        );
        app2.shutdown().await;

        // A different install (different device key) cannot take over the paired room: 409, reported
        // as a permanent failure after a single attempt instead of retrying forever.
        let other_dir = TempDir::new().unwrap();
        let mut intruder = SwiftOracleProcess::spawn_with_env(&[(
            "XCLOOM_AGENT_STATE_DIR",
            other_dir.path().to_string_lossy().into_owned(),
        )])
        .await;
        intruder
            .rpc(json!({"cmd": "agent_start", "env": agent_env_for(&payload)}))
            .await;
        let failed = intruder
            .rpc(json!({"cmd": "agent_wait_status", "want": "failed"}))
            .await;
        assert_eq!(failed["failed"].as_bool(), Some(true), "{failed}");
        assert!(
            failed["status"].as_str().unwrap().contains("409"),
            "{failed}"
        );
        assert_eq!(failed["pair_attempts"].as_u64(), Some(1), "{failed}");
        intruder.shutdown().await;
        relay_task.abort();
    }

    /// S1: the `xcloom://edge-pair?...` link is never applied on its own: weak links and links to a
    /// plaintext relay are refused, the tunnel stays idle, and nothing waits for approval.
    /// (Approval and pairing through a link are covered by `hot_agent_runtime_oracle.rs`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn agent_handles_pairing_deep_link_and_rejects_weak_links() {
        let _ = ensure_swift_oracle_binary();
        let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
        let relay_url = format!("http://127.0.0.1:{port}");
        let mut host = EdgeTunnelHostClient::new()
            .unwrap()
            .with_create_room_token(Some(create_tok))
            .with_ack_timeout(Some(LOADED_MACHINE_WAIT));
        let (_, _, _, payload) = host.create_room(&relay_url, None).await.unwrap();
        let state_dir = TempDir::new().unwrap();
        let mut app = SwiftOracleProcess::spawn_with_env(&[(
            "XCLOOM_AGENT_STATE_DIR",
            state_dir.path().to_string_lossy().into_owned(),
        )])
        .await;
        let idle = app.rpc(json!({"cmd": "agent_start", "env": {}})).await;
        assert_eq!(
            idle["status"].as_str(),
            Some("idle"),
            "no config yet: {idle}"
        );

        let weak = payload
            .pair_url
            .replace(
                &format!("secret={}", payload.pair_secret.as_deref().unwrap()),
                "secret=pin42",
            )
            .replace(
                "relay=http%3A%2F%2F127.0.0.1",
                "relay=https%3A%2F%2Frelay.example.test",
            );
        let rejected = app
            .rpc(json!({"cmd": "agent_handle_url", "url": weak}))
            .await;
        assert_eq!(rejected["ok"].as_bool(), Some(false), "{rejected}");
        assert!(
            rejected["rejection"].as_str().unwrap().contains("too weak"),
            "{rejected}"
        );
        let not_ours = app
            .rpc(json!({"cmd": "agent_handle_url", "url": "https://example.com/edge-pair"}))
            .await;
        assert_eq!(not_ours["ok"].as_bool(), Some(false));

        let plaintext = app
            .rpc(json!({"cmd": "agent_handle_url", "url": payload.pair_url}))
            .await;
        assert_eq!(plaintext["ok"].as_bool(), Some(false), "{plaintext}");
        assert!(
            plaintext["rejection"].as_str().unwrap().contains("https"),
            "{plaintext}"
        );
        assert_eq!(plaintext["pending_room"].as_str(), Some(""), "{plaintext}");
        assert_eq!(plaintext["status"].as_str(), Some("idle"), "{plaintext}");
        app.shutdown().await;
        relay_task.abort();
    }
}
