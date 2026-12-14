//! `xcloom mcp --profile`: what `tools/list` shows, what `tools/call` accepts, the safety hints,
//! and the `initialize` instructions.

use super::profile::CORE_TOOLS;
use super::schema::TOOL_SAFETY;
use super::*;
use clap::Parser;

fn respond(msg: Value, profile: McpProfile) -> Value {
    match classify_message(&msg, &mcp_tools_schema(), profile) {
        Incoming::Respond(v) => v,
        other => panic!("expected an immediate answer, got {other:?}"),
    }
}

fn tools_list_line(profile: McpProfile) -> String {
    let resp = respond(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        profile,
    );
    // The stdio writer sends `serde_json::to_vec` of the message plus a newline.
    serde_json::to_string(&resp).unwrap() + "\n"
}

/// The core `tools/list` response line, newline included, stays within 14 KiB.
const CORE_TOOLS_LIST_MAX_BYTES: usize = 14_336;

#[test]
fn core_tools_list_fits_the_budget_and_full_lists_every_tool() {
    let line = tools_list_line(McpProfile::Core);
    assert!(
        line.len() <= CORE_TOOLS_LIST_MAX_BYTES,
        "core tools/list is {} bytes, over the {CORE_TOOLS_LIST_MAX_BYTES}-byte budget",
        line.len()
    );
    let core: Value = serde_json::from_str(&line).unwrap();
    let names: Vec<&str> = core["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    let expected: Vec<&str> = CORE_TOOLS.iter().map(|t| t.name).collect();
    assert_eq!(names, expected);

    let full: Value = serde_json::from_str(&tools_list_line(McpProfile::Full)).unwrap();
    assert_eq!(
        full["result"]["tools"].as_array().unwrap().len(),
        mcp_tool_names_list().len()
    );
}

/// The core listing is the full listing with fewer arguments and shorter text: every listed
/// argument exists in the full schema with the same type and enum, required arguments are
/// listed, annotations are unchanged, no schema forbids extra arguments, and each tool has
/// 15 arguments at most and a one-sentence description.
#[test]
fn core_listing_is_a_shortened_subset_of_the_full_listing() {
    let full = mcp_tools_schema();
    let core = mcp_tools_for_profile(McpProfile::Core);
    for spec in CORE_TOOLS {
        let find = |list: &Value| -> Value {
            list.as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == spec.name)
                .unwrap_or_else(|| panic!("{} is not listed", spec.name))
                .clone()
        };
        let (f, c) = (find(&full), find(&core));
        let name = spec.name;
        assert_eq!(c["annotations"], f["annotations"], "{name}");
        let d = c["description"].as_str().unwrap();
        assert!(
            d.ends_with('.') && !d.trim_end_matches('.').contains(". "),
            "{name}: one sentence: {d}"
        );
        assert!(d.len() <= 200, "{name}: {} bytes", d.len());
        assert!(
            spec.args.len() <= 15,
            "{name}: {} arguments",
            spec.args.len()
        );
        let cprops = c["inputSchema"]["properties"].as_object().unwrap();
        assert_eq!(
            cprops.len(),
            spec.args.len(),
            "{name}: unknown core argument"
        );
        for (arg, text) in spec.args {
            let mut want = f["inputSchema"]["properties"][*arg].clone();
            assert!(want.is_object(), "{name}.{arg} is not in the full schema");
            want["description"] = json!(text);
            assert_eq!(cprops[*arg], want, "{name}.{arg}");
            assert!(text.len() <= 100, "{name}.{arg}: {} bytes", text.len());
        }
        for req in f["inputSchema"]["required"]
            .as_array()
            .into_iter()
            .flatten()
        {
            assert!(cprops.contains_key(req.as_str().unwrap()), "{name}: {req}");
        }
        for t in [&c, &f] {
            assert_ne!(
                t["inputSchema"]["additionalProperties"],
                json!(false),
                "{name}"
            );
        }
    }
}

#[test]
fn core_clients_can_discover_isolated_retries_and_still_send_flake_options() {
    let core = mcp_tools_for_profile(McpProfile::Core);
    let test = core
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "xcloom_test")
        .unwrap();
    let props = &test["inputSchema"]["properties"];
    assert_eq!(props["work_dir"]["type"], "string");
    assert_eq!(props["only_failed"]["type"], "boolean");

    let args = json!({"work_dir": "job-a", "only_failed": true, "retry_flakes": 1});
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "xcloom_test", "arguments": args}});
    match classify_message(&msg, &mcp_tools_schema(), McpProfile::Core) {
        Incoming::Call { args: got, .. } => assert_eq!(got, args),
        other => panic!("expected a test retry, got {other:?}"),
    }
}

/// A value of the type `prop` declares, so argument validation accepts it.
fn sample_value(prop: &Value) -> Value {
    if let Some(first) = prop["enum"].as_array().and_then(|e| e.first()) {
        return first.clone();
    }
    if let Some(first) = prop["anyOf"].as_array().and_then(|b| b.first()) {
        return sample_value(first);
    }
    let ty = match &prop["type"] {
        Value::Array(ts) => ts[0].as_str().unwrap().to_string(),
        t => t.as_str().unwrap_or("string").to_string(),
    };
    match ty.as_str() {
        "boolean" => json!(false),
        "integer" | "number" => json!(1),
        "array" => json!([]),
        "object" => json!({}),
        _ => json!("x"),
    }
}

#[test]
fn descriptions_do_not_repeat_enums_or_aliases() {
    for tool in mcp_tools_schema().as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        for (key, prop) in tool["inputSchema"]["properties"].as_object().unwrap() {
            let d = prop["description"].as_str().unwrap_or("");
            assert!(!d.contains("; one of: "), "{name}.{key}: {d}");
            assert!(!d.contains("(also accepted as "), "{name}.{key}: {d}");
            assert!(
                d.len() <= 1024,
                "{name}.{key} description is {} bytes",
                d.len()
            );
        }
        let d = tool["description"].as_str().unwrap();
        assert!(d.len() <= 1024, "{name} description is {} bytes", d.len());
    }
}

/// Under `core`, `tools/call` reaches the handler for every tool (38 with commercial features,
/// 37 in Fair Source builds), each with an argument only the full listing shows.
#[test]
fn every_tool_and_unlisted_argument_is_callable_under_core() {
    let core = mcp_tools_for_profile(McpProfile::Core);
    let listed = |tool: &str, arg: &str| {
        core.as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == tool && t["inputSchema"]["properties"].get(arg).is_some())
    };
    let full = mcp_tools_schema();
    let tools = full.as_array().unwrap();
    assert_eq!(tools.len(), mcp_tool_names_list().len());
    assert!((37..=38).contains(&tools.len()), "{}", tools.len());
    for (id, tool) in tools.iter().enumerate() {
        let name = tool["name"].as_str().unwrap();
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        // Prefer an argument other than `full_output`, which every tool takes.
        let (arg, prop) = props
            .iter()
            .filter(|(k, _)| !listed(name, k))
            .min_by_key(|(k, _)| *k == "full_output")
            .unwrap_or_else(|| panic!("{name}: the core listing shows every argument"));
        let mut args = serde_json::Map::new();
        for req in tool["inputSchema"]["required"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let req = req.as_str().unwrap();
            args.insert(req.into(), sample_value(&props[req]));
        }
        args.insert(arg.clone(), sample_value(prop));
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": args}});
        match classify_message(&msg, &full, McpProfile::Core) {
            Incoming::Call {
                name: called,
                args: got,
                ..
            } => {
                assert_eq!(called, name);
                assert!(got.get(arg.as_str()).is_some(), "{name}.{arg} was dropped");
            }
            other => panic!("{name} with unlisted `{arg}` is refused under core: {other:?}"),
        }
    }
    // Unknown tools and unknown arguments are still refused.
    for params in [
        json!({"name": "xcloom_doctor", "arguments": {}}),
        json!({"name": "xcloom_sim", "arguments": {"action": "tap", "no_such_arg": 1}}),
    ] {
        let msg = json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": params});
        let resp = match classify_message(&msg, &full, McpProfile::Core) {
            Incoming::Respond(v) => v,
            other => panic!("{other:?}"),
        };
        assert_eq!(resp["error"]["code"], -32602, "{resp}");
    }
}

#[test]
fn safety_hints_follow_the_table() {
    let tools = mcp_tools_schema();
    let names = mcp_tool_names_list();
    for name in &names {
        assert_eq!(
            TOOL_SAFETY.iter().filter(|(n, _, _)| n == name).count(),
            1,
            "{name} must appear once in TOOL_SAFETY"
        );
    }
    let hint = |tool: &str, key: &str| -> bool {
        tools
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == tool)
            .unwrap()["annotations"][key]
            .as_bool()
            .unwrap()
    };
    let mut destructive: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|n| hint(n, "destructiveHint"))
        .collect();
    destructive.sort_unstable();
    assert_eq!(
        destructive,
        [
            "xcloom_canvas",
            "xcloom_cas_gc",
            "xcloom_device",
            "xcloom_disk",
            "xcloom_frameworks",
            "xcloom_provision",
            "xcloom_sign",
            "xcloom_sim",
            "xcloom_testflight",
        ]
    );
    for read_only in [
        "xcloom_crash",
        "xcloom_logs",
        "xcloom_preflight",
        "xcloom_symbolicate",
    ] {
        assert!(hint(read_only, "readOnlyHint"), "{read_only}");
    }
    for routine in [
        "xcloom_build",
        "xcloom_test",
        "xcloom_explain",
        "xcloom_status",
        "xcloom_skill",
    ] {
        assert!(!hint(routine, "destructiveHint"), "{routine}");
    }
}

#[test]
fn initialize_returns_short_instructions_for_the_profile() {
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"}});
    let core = respond(init.clone(), McpProfile::Core);
    let text = core["result"]["instructions"].as_str().unwrap();
    assert!(text.split(". ").count() <= 5, "{text}");
    for needle in [
        "xcloom_build",
        "--profile full",
        "XCLOOM_MCP_PROFILE=full",
        "lists every argument",
        "shut down",
        "full_output",
        "null and empty fields",
    ] {
        assert!(text.contains(needle), "missing {needle}: {text}");
    }
    let full = respond(init, McpProfile::Full);
    assert!(full["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("every tool"));
}

#[test]
fn profile_flag_parses_defaults_to_core_and_reads_its_env_var() {
    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        serve: McpServeArgs,
    }
    let cmd = <T as clap::CommandFactory>::command();
    let arg = cmd
        .get_arguments()
        .find(|a| a.get_id() == "profile")
        .unwrap();
    assert_eq!(
        arg.get_env().and_then(|e| e.to_str()),
        Some("XCLOOM_MCP_PROFILE")
    );
    let parse = |args: &[&str]| crate::Cli::try_parse_from(args);
    for (argv, want) in [
        (
            &["xcloom", "mcp", "--profile", "full"][..],
            McpProfile::Full,
        ),
        (
            &["xcloom", "mcp", "--profile", "core"][..],
            McpProfile::Core,
        ),
    ] {
        let cli = parse(argv).unwrap();
        let crate::Commands::Workspace(crate::WorkspaceCommands::Mcp { serve, sub: None }) =
            cli.cmd
        else {
            panic!("{argv:?}")
        };
        assert_eq!(serve.profile, want);
    }
    let err = parse(&["xcloom", "mcp", "--profile", "everything"])
        .err()
        .unwrap();
    assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
}

/// `readOnlyHint` is true only for tools with no writing argument or action, and a tool that can
/// write in any action stays false: an `out`/`html`/`upload`-style argument or an `action` enum
/// with a writing value rules it out. The seven tools reviewed in round 3 each have one.
#[test]
fn read_only_tools_have_no_writing_argument() {
    const WRITING_ARGS: &[&str] = &[
        "out",
        "out_dir",
        "apply",
        "html",
        "emit_order_file",
        "upload",
        "cancel",
        "retry",
        "chrome_trace",
        "fix",
    ];
    let tools = mcp_tools_schema();
    let tools = tools.as_array().unwrap();
    let mut read_only = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        let writes: Vec<&str> = WRITING_ARGS
            .iter()
            .copied()
            .filter(|a| props.contains_key(*a))
            .collect();
        if tool["annotations"]["readOnlyHint"] == json!(true) {
            assert!(
                writes.is_empty(),
                "{name} is read-only but takes {writes:?}"
            );
            assert!(props.get("action").is_none(), "{name}: review each action");
            read_only.push(name);
        }
    }
    read_only.sort_unstable();
    assert_eq!(
        read_only,
        [
            "xcloom_crash",
            "xcloom_logs",
            "xcloom_preflight",
            "xcloom_symbolicate"
        ]
    );
    // Reviewed and left writable; the reason is next to each row in `TOOL_SAFETY`.
    for (name, writing) in [
        ("xcloom_status", "cancel"),
        ("xcloom_toolchain", "out"),
        ("xcloom_explain", "apply"),
        ("xcloom_xray", "html"),
        ("xcloom_trace", "chrome_trace"),
        ("xcloom_disk", "apply"),
        ("xcloom_frameworks", "action"),
    ] {
        let tool = tools.iter().find(|t| t["name"] == name).unwrap();
        assert!(
            tool["inputSchema"]["properties"].get(writing).is_some(),
            "{name} no longer takes `{writing}`; review whether it is read-only now"
        );
        assert_eq!(tool["annotations"]["readOnlyHint"], json!(false), "{name}");
    }
}
