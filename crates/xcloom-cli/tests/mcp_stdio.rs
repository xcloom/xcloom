//! End-to-end tests for the `xcloom mcp` stdio JSON-RPC server.
//!
//! The real binary runs with a cleared environment, a temporary `HOME`, and no cluster or
//! App Store Connect settings, so no tool call can reach a real service. Reads use
//! channel deadlines instead of fixed waits.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(20);

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    _home: tempfile::TempDir,
}

impl Server {
    fn start(extra_env: &[(&str, &str)]) -> Self {
        Self::start_with(&[], extra_env)
    }

    fn start_with(extra_args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        let home = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_xcloom"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env("XCLOOM_MCP_TEST_HOOKS", "1")
            .current_dir(home.path())
            .arg("mcp")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let v: Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("server wrote non-JSON line ({e}): {line}"));
                if tx.send(v).is_err() {
                    break;
                }
            }
        });
        Server {
            child,
            stdin,
            lines: rx,
            _home: home,
        }
    }

    fn send_raw(&mut self, raw: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(raw.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn send(&mut self, v: Value) {
        self.send_raw(&v.to_string());
    }

    fn next(&self) -> Value {
        self.lines
            .recv_timeout(DEADLINE)
            .expect("timed out waiting for a line from the MCP server")
    }

    /// Reads until the response with `id` arrives; returns it plus everything seen before it.
    fn response(&self, id: Value) -> (Value, Vec<Value>) {
        let mut before = Vec::new();
        loop {
            let v = self.next();
            if v.get("id") == Some(&id) && (v.get("result").is_some() || v.get("error").is_some()) {
                return (v, before);
            }
            before.push(v);
        }
    }

    fn call(&mut self, id: i64, name: &str, args: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}));
        self.response(json!(id)).0
    }

    /// Closes stdin, collects the remaining output, and checks the server exits cleanly.
    fn finish(mut self) -> Vec<Value> {
        drop(self.stdin.take());
        let mut rest = Vec::new();
        while let Ok(v) = self.lines.recv_timeout(DEADLINE) {
            rest.push(v);
        }
        let (tx, rx) = mpsc::channel();
        let mut child = self.child;
        std::thread::spawn(move || {
            let _ = tx.send(child.wait());
        });
        let status = rx
            .recv_timeout(DEADLINE)
            .expect("server did not exit after stdin closed");
        assert!(status.unwrap().success());
        rest
    }
}

fn initialize(srv: &mut Server, id: i64, version: &str) -> Value {
    srv.send(
        json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{
        "protocolVersion": version, "capabilities": {}, "clientInfo": {"name":"t","version":"0"}}}),
    );
    srv.response(json!(id)).0
}

#[test]
fn mcp_initialize_negotiates_protocol_version() {
    let mut srv = Server::start(&[]);
    for v in ["2025-06-18", "2025-03-26", "2024-11-05"] {
        let r = initialize(&mut srv, 1, v);
        assert_eq!(
            r["result"]["protocolVersion"], v,
            "supported version must be echoed"
        );
    }
    let r = initialize(&mut srv, 2, "1999-01-01");
    let latest = r["result"]["protocolVersion"].as_str().unwrap().to_string();
    assert!(
        latest.as_str() >= "2025-06-18",
        "unknown version gets the latest supported: {latest}"
    );
    let r = initialize(&mut srv, 3, &latest);
    assert_eq!(r["result"]["protocolVersion"], latest.as_str());
    assert_eq!(r["result"]["serverInfo"]["name"], "xcloom");
    srv.finish();
}

#[test]
fn mcp_tools_list_has_annotations_enums_and_property_descriptions() {
    let mut srv = Server::start(&[("XCLOOM_MCP_PROFILE", "full")]);
    srv.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let r = srv.response(json!(1)).0;
    let tools = r["result"]["tools"].as_array().unwrap();
    // 37 tools in Fair Source builds, 38 with commercial features.
    assert!((37..=38).contains(&tools.len()), "{} tools", tools.len());
    let find = |n: &str| {
        tools
            .iter()
            .find(|t| t["name"] == n)
            .unwrap_or_else(|| panic!("no tool {n}"))
    };

    for t in tools {
        let name = t["name"].as_str().unwrap();
        assert!(!name.starts_with("__"), "test hooks must never be listed");
        let a = &t["annotations"];
        assert!(
            a["title"].as_str().is_some_and(|s| !s.is_empty()),
            "{name}: title"
        );
        for hint in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(a[hint].is_boolean(), "{name}: missing annotations.{hint}");
        }
        for (prop, schema) in t["inputSchema"]["properties"].as_object().unwrap() {
            assert!(
                schema["description"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()),
                "{name}.{prop} lacks a description"
            );
        }
        if let Some(action) = t["inputSchema"]["properties"].get("action") {
            assert!(
                action["enum"].is_array(),
                "{name}.action must list its values in `enum`"
            );
        }
    }

    for n in [
        "xcloom_symbolicate",
        "xcloom_preflight",
        "xcloom_crash",
        "xcloom_logs",
    ] {
        assert_eq!(
            find(n)["annotations"]["readOnlyHint"],
            true,
            "{n} is read-only"
        );
    }
    for n in [
        "xcloom_testflight",
        "xcloom_provision",
        "xcloom_sign",
        "xcloom_cas_gc",
        "xcloom_canvas",
        "xcloom_sim",
        "xcloom_device",
        "xcloom_disk",
        "xcloom_frameworks",
    ] {
        let a = &find(n)["annotations"];
        assert_eq!(a["readOnlyHint"], false, "{n}");
        assert_eq!(a["destructiveHint"], true, "{n} must be marked destructive");
    }
    assert_eq!(
        find("xcloom_testflight")["annotations"]["openWorldHint"],
        true
    );

    let props = |n: &str| find(n)["inputSchema"]["properties"].clone();
    let sim_actions = props("xcloom_sim")["action"]["enum"]
        .as_array()
        .unwrap()
        .clone();
    assert!(sim_actions.contains(&json!("launch_instrumented")));
    assert!(props("xcloom_matrix").get("states").is_some());
    assert_eq!(
        props("xcloom_canvas")["duo_posture"]["enum"],
        json!(["folded", "unfolded", "unfolded_portrait", "tent"])
    );
    assert!(props("xcloom_build")["platform"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("ios-simulator")));
    assert_eq!(
        props("xcloom_preflight")["method"]["enum"],
        json!(["app-store", "ad-hoc", "development", "enterprise"])
    );
    for n in [
        "xcloom_build",
        "xcloom_status",
        "xcloom_skill",
        "xcloom_explain",
    ] {
        assert_eq!(
            find(n)["annotations"]["destructiveHint"],
            false,
            "{n} is not destructive"
        );
    }
    srv.finish();
}

fn listed_tool_count(srv: &mut Server) -> usize {
    srv.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let r = srv.response(json!(1)).0;
    r["result"]["tools"].as_array().unwrap().len()
}

/// `--profile` wins over `XCLOOM_MCP_PROFILE`, which wins over the `core` default; an invalid
/// value is a usage error (exit 2) before the server starts.
#[test]
fn mcp_profile_flag_beats_env_and_invalid_values_are_usage_errors() {
    let mut srv = Server::start(&[]);
    let core = listed_tool_count(&mut srv);
    srv.finish();
    assert_eq!(core, 11);

    let mut srv = Server::start(&[("XCLOOM_MCP_PROFILE", "full")]);
    let full = listed_tool_count(&mut srv);
    srv.finish();
    assert!(full >= 37, "{full}");

    let mut srv = Server::start_with(&["--profile", "core"], &[("XCLOOM_MCP_PROFILE", "full")]);
    assert_eq!(listed_tool_count(&mut srv), core);
    srv.finish();

    for (args, env) in [
        (&["--profile", "all"][..], &[][..]),
        (&[][..], &[("XCLOOM_MCP_PROFILE", "everything")][..]),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_xcloom"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", tempfile::tempdir().unwrap().path())
            .envs(env.iter().copied())
            .arg("mcp")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?} {env:?}");
    }
}

/// Under the default core profile an argument only the full listing shows reaches the tool,
/// and the JSON result is one line without empty fields; `full_output` returns it unchanged.
#[test]
fn mcp_core_accepts_full_only_arguments_and_returns_compact_json() {
    let mut srv = Server::start(&[]);
    srv.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let list = srv.response(json!(1)).0;
    let toolchain = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xcloom_toolchain")
        .unwrap()
        .clone();
    assert!(toolchain["inputSchema"]["properties"].get("arch").is_none());

    let r = srv.call(
        2,
        "xcloom_toolchain",
        json!({"action": "setup_script", "arch": "aarch64", "prefix": "/opt/xtc"}),
    );
    assert_eq!(r["result"]["isError"], false, "{r}");
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!text.contains("\n  \""), "result is not compact: {text}");
    let doc: Value = serde_json::from_str(text).unwrap();
    assert_eq!(doc["arch"], "aarch64");
    assert_eq!(doc["prefix"], "/opt/xtc");

    let r = srv.call(
        3,
        "xcloom_toolchain",
        json!({"action": "setup_script", "arch": "aarch64", "full_output": true}),
    );
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("\n  \"arch\": \"aarch64\""), "{text}");
    srv.finish();
}

#[test]
fn mcp_rejects_invalid_envelopes_per_json_rpc() {
    let mut srv = Server::start(&[]);
    // Missing `jsonrpc` -> -32600 Invalid Request, echoing the id.
    srv.send(json!({"id": 5, "method": "ping"}));
    let (r, _) = srv.response(json!(5));
    assert_eq!(r["error"]["code"], -32600, "{r}");

    // A JSON array (batch) is answered with a single -32600 error (batching is not supported).
    srv.send_raw(r#"[{"jsonrpc":"2.0","id":6,"method":"ping"}]"#);
    srv.send(json!({"jsonrpc":"2.0","id":7,"method":"ping"}));
    let (r7, before) = srv.response(json!(7));
    assert_eq!(r7["result"], json!({}));
    assert!(
        before
            .iter()
            .any(|v| v["error"]["code"] == -32600 && v["id"].is_null()),
        "array request must get -32600, saw: {before:?}"
    );

    // Non-object, unknown method, unknown tool, and an unknown notification.
    srv.send_raw("42");
    srv.send(json!({"jsonrpc":"2.0","method":"notifications/something"}));
    srv.send(json!({"jsonrpc":"2.0","id":8,"method":"no/such/method"}));
    let (r8, before8) = srv.response(json!(8));
    assert_eq!(r8["error"]["code"], -32601);
    assert_eq!(
        before8.len(),
        1,
        "only the non-object line gets an error: {before8:?}"
    );
    assert_eq!(before8[0]["error"]["code"], -32600);

    srv.send(json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"xcloom_nope","arguments":{}}}));
    let (r9, _) = srv.response(json!(9));
    assert_eq!(r9["error"]["code"], -32602, "{r9}");
    let rest = srv.finish();
    assert!(
        rest.is_empty(),
        "notifications must never be answered: {rest:?}"
    );
}

#[test]
fn mcp_tool_call_does_not_block_ping_and_honours_cancellation() {
    let mut srv = Server::start(&[("XCLOOM_MCP_PROGRESS_INTERVAL_MS", "20")]);
    srv.send(
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{
        "name":"__xcloom_test_hang","arguments":{},"_meta":{"progressToken":"tok-10"}}}),
    );

    let mut progress = Vec::new();
    while progress.len() < 2 {
        let v = srv.next();
        assert_ne!(
            v.get("id"),
            Some(&json!(10)),
            "hanging call must not complete: {v}"
        );
        if v["method"] == "notifications/progress" {
            assert_eq!(v["params"]["progressToken"], "tok-10");
            progress.push(v["params"]["progress"].as_f64().unwrap());
        }
    }
    assert!(
        progress[1] > progress[0],
        "progress must increase: {progress:?}"
    );

    srv.send(json!({"jsonrpc":"2.0","id":11,"method":"ping"}));
    let (pong, before) = srv.response(json!(11));
    assert_eq!(pong["result"], json!({}));
    assert!(before.iter().all(|v| v.get("id") != Some(&json!(10))));

    srv.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10,"reason":"test"}}));
    srv.send(json!({"jsonrpc":"2.0","id":12,"method":"ping"}));
    let (_, before) = srv.response(json!(12));
    assert!(before.iter().all(|v| v.get("id") != Some(&json!(10))));
    let rest = srv.finish();
    assert!(
        rest.iter().all(|v| v.get("id") != Some(&json!(10))),
        "a cancelled request must get no response: {rest:?}"
    );
}

#[test]
fn mcp_tool_call_times_out_with_is_error() {
    let mut srv = Server::start(&[("XCLOOM_MCP_TOOL_TIMEOUT_SECS", "0.2")]);
    let r = srv.call(20, "__xcloom_test_hang", json!({}));
    assert_eq!(r["result"]["isError"], true, "{r}");
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("timed out"), "{text}");
    srv.finish();
}

#[test]
fn mcp_failed_tool_results_set_is_error() {
    let work = tempfile::tempdir().unwrap();
    let app = work.path().join("Broken.app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.broken</string><key>CFBundleExecutable</key><string>Broken</string></dict></plist>"#,
    )
    .unwrap();
    let empty_repo: PathBuf = work.path().join("empty-repo");
    std::fs::create_dir_all(&empty_repo).unwrap();

    let mut srv = Server::start(&[]);
    // Preflight that runs but finds blocking issues reports `ok: false` -> isError.
    let r = srv.call(30, "xcloom_preflight", json!({"target": app}));
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert!(r["result"]["content"].to_string().contains("ITMS-"), "{r}");

    // Tool errors (missing artifact, local build with no project) -> isError.
    let r = srv.call(
        31,
        "xcloom_preflight",
        json!({"target": work.path().join("missing.ipa")}),
    );
    assert_eq!(r["result"]["isError"], true, "{r}");
    let r = srv.call(
        32,
        "xcloom_build",
        json!({"repo_dir": empty_repo, "local": true}),
    );
    assert_eq!(r["result"]["isError"], true, "{r}");

    // A successful read-only call is not an error.
    let r = srv.call(33, "xcloom_toolchain", json!({"action": "dockerfile"}));
    assert_eq!(r["result"]["isError"], false, "{r}");
    srv.finish();
}
