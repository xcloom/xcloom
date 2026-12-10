use super::*;
use crate::mcp_server::schema::mcp_tools_schema;
use serde_json::json;

fn normalize(tool: &str, args: Value) -> Result<Map<String, Value>, String> {
    let mut m = args.as_object().cloned().unwrap();
    normalize_tool_args(&mcp_tools_schema(), tool, &mut m).map(|()| m)
}

#[test]
fn unknown_argument_is_rejected_with_the_closest_valid_name() {
    let err = normalize(
        "xcloom_preflight",
        json!({"target": "a.ipa", "metod": "development"}),
    )
    .unwrap_err();
    assert!(err.contains("`metod` (did you mean `method`?)"), "{err}");
    assert!(err.contains("valid arguments:"), "{err}");

    let err = normalize("xcloom_test", json!({"repo_directory": "/tmp/x"})).unwrap_err();
    assert!(err.contains("did you mean `repo_dir`?"), "{err}");

    let err = normalize("xcloom_explain", json!({"zzzzzz": 1})).unwrap_err();
    assert!(err.contains("no argument `zzzzzz`;"), "{err}");
}

#[test]
fn cli_flag_names_are_renamed_to_the_documented_argument() {
    let m = normalize("xcloom_test", json!({"repo": "/tmp/app", "scheme": "App"})).unwrap();
    assert_eq!(m["repo_dir"], "/tmp/app");
    assert!(!m.contains_key("repo"));

    let m = normalize(
        "xcloom_symbolicate",
        json!({"crash": "a.ips", "load_addr": "0x1000", "dsym": "A.dSYM"}),
    )
    .unwrap();
    assert_eq!(m["crash_file"], "a.ips");
    assert_eq!(m["load_address"], "0x1000");

    // The same value under both names is fine; different values are an error.
    assert!(normalize("xcloom_test", json!({"repo": "/a", "repo_dir": "/a"})).is_ok());
    let err = normalize("xcloom_test", json!({"repo": "/a", "repo_dir": "/b"})).unwrap_err();
    assert!(err.contains("pass only `repo_dir`"), "{err}");

    // An alias applies only to tools that have the documented argument.
    let err = normalize("xcloom_preflight", json!({"target": "a.ipa", "repo": "/a"})).unwrap_err();
    assert!(err.contains("`repo`"), "{err}");
}

#[test]
fn every_alias_names_a_documented_argument() {
    let tools = mcp_tools_schema();
    for (tool, alias, canonical) in ARG_ALIASES {
        let users: Vec<&Value> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| *tool == "*" || t["name"] == *tool)
            .filter(|t| t["inputSchema"]["properties"].get(*canonical).is_some())
            .collect();
        assert!(
            !users.is_empty(),
            "alias `{alias}` -> `{canonical}` matches no tool"
        );
        for t in users {
            let props = &t["inputSchema"]["properties"];
            assert!(
                props.get(*alias).is_none(),
                "{}: alias `{alias}` is also a property",
                t["name"]
            );
        }
    }
    for t in tools.as_array().unwrap() {
        assert!(
            t["inputSchema"]["properties"].get("full_output").is_some(),
            "{} lacks full_output",
            t["name"]
        );
    }
}

#[test]
fn tools_call_with_an_unknown_argument_is_a_json_rpc_invalid_params_error() {
    let tools = mcp_tools_schema();
    let msg = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "xcloom_preflight", "arguments": {"metod": "development", "target": "x.ipa"}}});
    match crate::mcp_server::classify_message(&msg, &tools, crate::mcp_server::McpProfile::Full) {
        crate::mcp_server::Incoming::Respond(v) => {
            assert_eq!(v["error"]["code"], -32602, "{v}");
            let m = v["error"]["message"].as_str().unwrap();
            assert!(m.contains("did you mean `method`?"), "{m}");
        }
        other => panic!("expected an error response, got {other:?}"),
    }
    let msg = json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {"name": "xcloom_test", "arguments": {"repo": "/tmp/x", "dry_run": true}}});
    match crate::mcp_server::classify_message(&msg, &tools, crate::mcp_server::McpProfile::Full) {
        crate::mcp_server::Incoming::Call { args, .. } => {
            assert_eq!(args, json!({"repo_dir": "/tmp/x", "dry_run": true}));
        }
        other => panic!("expected a call, got {other:?}"),
    }
}

/// The call is answered with -32602 by `classify_message`, before any tool code runs.
fn rejected_before_dispatch(tool: &str, args: Value) -> String {
    let msg = json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": tool, "arguments": args}});
    match crate::mcp_server::classify_message(
        &msg,
        &mcp_tools_schema(),
        crate::mcp_server::McpProfile::Full,
    ) {
        crate::mcp_server::Incoming::Respond(v) => {
            assert_eq!(v["error"]["code"], -32602, "{v}");
            v["error"]["message"].as_str().unwrap().to_string()
        }
        other => panic!("{tool}: expected -32602 before dispatch, got {other:?}"),
    }
}

#[test]
fn a_string_where_a_boolean_belongs_never_reads_as_false() {
    // `"dry_run": "true"` used to read as `false` (`as_bool()` is None) and run the real upload.
    let m = rejected_before_dispatch(
        "xcloom_testflight",
        json!({"repo_dir": "/tmp/app", "dry_run": "true", "allow_asc_writes": true}),
    );
    assert!(
        m.contains("argument `dry_run` must be a boolean") && m.contains("got the string \"true\""),
        "{m}"
    );
    let m = rejected_before_dispatch(
        "xcloom_provision",
        json!({"bundle_ids": ["com.example.app"], "dry_run": "yes"}),
    );
    assert!(m.contains("`dry_run` must be a boolean"), "{m}");

    // Other types and array items are checked too; every wrong argument is listed.
    let m = rejected_before_dispatch(
        "xcloom_provision",
        json!({"bundle_ids": "com.example.app", "revoke_expired": 1}),
    );
    assert!(m.contains("`bundle_ids` must be an array"), "{m}");
    assert!(m.contains("`revoke_expired` must be a boolean"), "{m}");
    let m = rejected_before_dispatch(
        "xcloom_testflight",
        json!({"repo_dir": "/tmp/app", "groups": ["QA", 7]}),
    );
    assert!(
        m.contains("`groups` must be an array of strings, but item 1 is the number 7"),
        "{m}"
    );
    let m = rejected_before_dispatch("xcloom_cas_gc", json!({"max_age_days": "30"}));
    assert!(m.contains("`max_age_days` must be an integer"), "{m}");

    // Right types, and `null` for an optional argument, pass.
    assert!(normalize(
        "xcloom_testflight",
        json!({"repo_dir": "/tmp/app", "dry_run": true, "groups": ["QA"], "wait": null})
    )
    .is_ok());
    assert!(normalize("xcloom_cas_gc", json!({"max_gb": 20, "max_age_days": 30})).is_ok());

    // Newly exposed `xcloom_test` and `xcloom_build` params reject wrong JSON types with -32602.
    let m = rejected_before_dispatch(
        "xcloom_test",
        json!({"repo_dir": "/tmp/app", "stock": "true", "no_cache": "false", "only_testing": "AppTests"}),
    );
    assert!(m.contains("`stock` must be a boolean"), "{m}");
    assert!(m.contains("`no_cache` must be a boolean"), "{m}");
    assert!(m.contains("`only_testing` must be an array"), "{m}");

    let m = rejected_before_dispatch(
        "xcloom_test",
        json!({"repo_dir": "/tmp/app", "only_testing": ["AppTests", 42]}),
    );
    assert!(
        m.contains("`only_testing` must be an array of strings, but item 1 is the number 42"),
        "{m}"
    );

    let m = rejected_before_dispatch(
        "xcloom_build",
        json!({"repo_dir": "/tmp/app", "explain_cache": "true", "team_id": 123}),
    );
    assert!(m.contains("`explain_cache` must be a boolean"), "{m}");
    assert!(m.contains("`team_id` must be a string"), "{m}");

    assert!(normalize(
        "xcloom_test",
        json!({"repo_dir": "/tmp/app", "only_testing": ["AppTests/AuthTests/testLogin"], "stock": true, "no_cache": true})
    )
    .is_ok());
    assert!(normalize(
        "xcloom_build",
        json!({
            "repo_dir": "/tmp/app",
            "explain_cache": true,
            "team_id": "TEAM123456",
            "p12": "/tmp/dev.p12",
            "p12_password": "secret",
            "profile": "/tmp/app.mobileprovision",
            "cert": "/tmp/cert.pem",
            "key": "/tmp/key.pem",
            "workspace_root": "/tmp/mono"
        })
    )
    .is_ok());
}

#[test]
fn sensitive_argument_type_errors_never_echo_secret_values() {
    let m_build = rejected_before_dispatch(
        "xcloom_build",
        json!({"repo_dir": "/tmp/app", "p12": "/tmp/dev.p12", "p12_password": 123456}),
    );
    assert!(
        m_build.contains("`p12_password` must be a string") && m_build.contains("got a number"),
        "{m_build}"
    );
    assert!(
        !m_build.contains("123456"),
        "numeric p12_password must never be echoed in -32602 error: {m_build}"
    );

    let m_repro = rejected_before_dispatch(
        "xcloom_repro",
        json!({"action": "pack", "input_dir": "/tmp/in", "out": "/tmp/out.xclr", "key_hex": 987654}),
    );
    assert!(
        m_repro.contains("`key_hex` must be a string") && m_repro.contains("got a number"),
        "{m_repro}"
    );
    assert!(
        !m_repro.contains("987654"),
        "numeric key_hex must never be echoed in -32602 error: {m_repro}"
    );

    let m_prov = rejected_before_dispatch(
        "xcloom_provision",
        json!({"bundle_ids": ["com.example.app"], "p12_password": true}),
    );
    assert!(
        m_prov.contains("`p12_password` must be a string") && m_prov.contains("got a boolean"),
        "{m_prov}"
    );
    assert!(
        !m_prov.contains("true"),
        "boolean p12_password must never be echoed in -32602 error: {m_prov}"
    );
}

/// Keys that appear twice in one JSON object literal of `src`, as `line: key`. `json!` keeps
/// only the last of them, so a duplicate silently replaces an earlier property.
fn duplicate_object_keys(src: &str) -> Vec<String> {
    let bytes = src.as_bytes();
    let mut frames: Vec<std::collections::BTreeSet<String>> = vec![Default::default()];
    let mut dups = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => line += 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'{' => frames.push(Default::default()),
            b'}' => {
                frames.pop();
                if frames.is_empty() {
                    frames.push(Default::default());
                }
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    } else if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                let key = &src[start..i.min(src.len())];
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b':') && bytes.get(j + 1) != Some(&b':') {
                    let frame = frames.last_mut().expect("frame");
                    if !frame.insert(key.to_string()) {
                        dups.push(format!("{line}: {key}"));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    dups
}

#[test]
fn no_schema_object_defines_a_key_twice() {
    let dups = duplicate_object_keys(include_str!("schema.rs"));
    assert!(
        dups.is_empty(),
        "duplicate keys in mcp_server/schema.rs: {dups:?}"
    );
    // The scanner itself finds a duplicate.
    let found = duplicate_object_keys(
        "json!({\"a\": {\"steps\": 1, \"x\": {\"steps\": 2}, \"steps\": []}})",
    );
    assert_eq!(found, vec!["1: steps".to_string()]);
}

#[test]
fn drag_takes_an_integer_steps_and_flow_an_array() {
    let m = normalize(
        "xcloom_sim",
        json!({"action": "drag", "from": "10,10", "to": "200,10", "steps": 50}),
    )
    .unwrap();
    assert_eq!(m["steps"], 50);
    normalize(
        "xcloom_sim",
        json!({"action": "flow", "steps": [{"op": "tap", "target": "label:OK"}]}),
    )
    .unwrap();
    let err = normalize("xcloom_sim", json!({"action": "drag", "steps": "50"})).unwrap_err();
    assert!(
        err.contains("`steps` must be an integer or an array"),
        "{err}"
    );
}

#[test]
fn testflight_accepts_the_signing_files_build_accepts() {
    for tool in ["xcloom_build", "xcloom_testflight"] {
        normalize(
            tool,
            json!({
                "cert": "c.pem", "key": "k.pem", "chain": "ca.pem",
                "p12_password": "x", "extension_profile": ["ext.mobileprovision"]
            }),
        )
        .unwrap_or_else(|e| panic!("{tool}: {e}"));
    }
}

#[test]
fn e2e_out_dir_is_another_name_for_artifacts_dir() {
    let m = normalize("xcloom_e2e", json!({"flow": "f.yaml", "out_dir": "/tmp/a"})).unwrap();
    assert_eq!(m["artifacts_dir"], "/tmp/a");
    assert!(!m.contains_key("out_dir"));
}

#[test]
fn any_of_properties_validate_types_and_redact_passcode() {
    // xcloom_test: filter accepts string or string[], affected accepts string or bool
    assert!(normalize(
        "xcloom_test",
        json!({"filter": "AuthTests", "affected": true})
    )
    .is_ok());
    assert!(normalize(
        "xcloom_test",
        json!({"filter": ["SuiteA", "SuiteB"], "affected": "main..HEAD"})
    )
    .is_ok());
    let err = rejected_before_dispatch("xcloom_test", json!({"filter": ["SuiteA", 7]}));
    assert!(
        err.contains("`filter` must be an array of strings, but item 1 is the number 7"),
        "{err}"
    );
    let err = rejected_before_dispatch("xcloom_test", json!({"filter": 42, "affected": 99}));
    assert!(
        err.contains("`filter` must be a string or an array"),
        "{err}"
    );
    assert!(
        err.contains("`affected` must be a string or a boolean"),
        "{err}"
    );

    // xcloom_ota: badge and tunnel accept string or bool; passcode redacts wrong types
    assert!(normalize(
        "xcloom_ota",
        json!({"action": "serve", "target": "App.ipa", "badge": false, "tunnel": true})
    )
    .is_ok());
    let err = rejected_before_dispatch(
        "xcloom_ota",
        json!({"action": "preview", "badge": 123, "tunnel": 456, "passcode": 998877}),
    );
    assert!(
        err.contains("`badge` must be a string or a boolean"),
        "{err}"
    );
    assert!(
        err.contains("`tunnel` must be a string or a boolean"),
        "{err}"
    );
    assert!(
        err.contains("`passcode` must be a string") && err.contains("got a number"),
        "{err}"
    );
    assert!(!err.contains("998877"), "passcode must not echo: {err}");

    // xcloom_ux / xcloom_sim display: string or integer allowed, boolean rejected
    assert!(normalize("xcloom_ux", json!({"action": "explore", "display": 1})).is_ok());
    let err = rejected_before_dispatch("xcloom_ux", json!({"action": "explore", "display": true}));
    assert!(
        err.contains("`display` must be a string or an integer"),
        "{err}"
    );

    // xcloom_tunnel fingerprint alias maps to device
    let m = normalize(
        "xcloom_tunnel",
        json!({"action": "approve", "fingerprint": "AB12 CD34"}),
    )
    .unwrap();
    assert_eq!(m["device"], "AB12 CD34");
    assert!(!m.contains_key("fingerprint"));

    // xcloom_sign profile_dir alias maps to profile_dirs
    let m = normalize(
        "xcloom_sign",
        json!({"action": "import-keychain", "profile_dir": ["/tmp/profiles"]}),
    )
    .unwrap();
    assert_eq!(m["profile_dirs"], json!(["/tmp/profiles"]));
    assert!(!m.contains_key("profile_dir"));
}

#[tokio::test]
async fn dirty_reaches_remote_builds_but_never_a_testflight_run() {
    // `xcloom_build` accepts `dirty` and wires it into the build options.
    let msg = json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": {"name": "xcloom_build", "arguments": {"repo_dir": "/tmp/x", "dirty": true}}});
    match crate::mcp_server::classify_message(
        &msg,
        &mcp_tools_schema(),
        crate::mcp_server::McpProfile::Full,
    ) {
        crate::mcp_server::Incoming::Call { args, .. } => {
            assert!(crate::mcp_server::build_args_from_mcp(&args).unwrap().dirty);
        }
        other => panic!("expected a call, got {other:?}"),
    }
    let m = rejected_before_dispatch(
        "xcloom_testflight",
        json!({"repo_dir": "/tmp/x", "dirty": true}),
    );
    assert!(m.contains("`dirty`"), "{m}");

    // Past the schema check, the dispatcher still drops `dirty` for TestFlight.
    let (_td, repo, _head) =
        crate::scanner::tests::committed_repo(&[("App.swift", "struct App {}\n")]);
    std::fs::write(repo.join("App.swift"), "struct App { var wip = 1 }\n").unwrap();
    let args = json!({"repo_dir": repo, "local": true, "dry_run": true, "dirty": true});
    let err = crate::mcp_server::dispatch_mcp_tool_call("xcloom_testflight", args.clone())
        .await
        .expect_err("a dirty tree never reaches TestFlight through MCP");
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");
    let plan = crate::mcp_server::dispatch_mcp_tool_call("xcloom_build", args)
        .await
        .unwrap();
    assert!(plan.contains("\"dry_run\""), "{plan}");
}

#[test]
fn platform_arguments_accept_aliases_and_reject_unknown_names_before_dispatch() {
    for tool in ["xcloom_build", "xcloom_test", "xcloom_hot"] {
        let m = rejected_before_dispatch(
            tool,
            json!({"repo_dir": "/tmp/app", "platform": "ios-simualtor"}),
        );
        assert!(
            m.contains(
                "`platform`: unknown platform 'ios-simualtor' (did you mean 'ios-simulator'?)"
            ),
            "{tool}: {m}"
        );
        let m =
            rejected_before_dispatch(tool, json!({"repo_dir": "/tmp/app", "platform": "banana"}));
        assert!(
            m.contains("valid platforms: ios, ios-simulator, macos"),
            "{tool}: {m}"
        );
    }
    let args = normalize(
        "xcloom_build",
        json!({"repo_dir": "/tmp/app", "platform": "Sim"}),
    )
    .unwrap();
    assert_eq!(args["platform"], "ios-simulator");
    let args = normalize(
        "xcloom_build",
        json!({"repo_dir": "/tmp/app", "platform": "ipados"}),
    )
    .unwrap();
    assert_eq!(args["platform"], "ios");
}

/// The `error` object of the JSON document in an MCP `isError` result.
fn result_error(result: &Value) -> Value {
    assert_eq!(result["isError"], true, "{result}");
    let doc = result["content"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["text"].as_str())
        .find_map(|t| serde_json::from_str::<Value>(t).ok())
        .expect("an isError result carries the JSON error document");
    doc["error"].clone()
}

/// Leaving out an argument is a `usage_error` (exit code 2) whether the schema lists it as
/// `required` (answered before the tool runs) or only one action needs it (raised by the
/// handler), and both name the call to make next. Naming an argument the tool does not have
/// stays a JSON-RPC -32602 error.
#[tokio::test]
async fn missing_required_arguments_are_usage_errors_with_the_next_call() {
    let tools = mcp_tools_schema();
    let call = |name: &str, arguments: Value| {
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}})
    };
    for (tool, args, arg) in [
        ("xcloom_merge", json!({}), "action"),
        ("xcloom_preflight", json!({"method": "app-store"}), "target"),
        ("xcloom_sim", json!({"action": null}), "action"),
    ] {
        let resp = crate::mcp_server::handle_mcp_request(&call(tool, args), &tools)
            .await
            .unwrap();
        assert!(resp.get("error").is_none(), "{tool}: {resp}");
        let error = result_error(&resp["result"]);
        assert_eq!(error["code"], "usage_error", "{tool}: {error}");
        assert_eq!(error["exit_code"], 2, "{tool}");
        assert_eq!(error["message"], format!("{tool} requires `{arg}`"));
        let next = error["next_command"].as_str().unwrap();
        let (name, next_args) = next.split_once(' ').unwrap();
        assert_eq!(name, tool, "{next}");
        let value = serde_json::from_str::<Value>(next_args).unwrap()[arg].clone();
        let value = value.as_str().unwrap();
        assert!(value.starts_with('<') && value.ends_with('>'), "{next}");
    }

    // `xcloom_provision` accepts either `bundle_ids` or `dev_for`; omitting both is a usage_error
    // naming the MCP JSON fields and preserving the structured `next_command` call hint.
    let prov_resp =
        crate::mcp_server::handle_mcp_request(&call("xcloom_provision", json!({})), &tools)
            .await
            .unwrap();
    assert!(prov_resp.get("error").is_none(), "{prov_resp}");
    let prov_err = result_error(&prov_resp["result"]);
    assert_eq!(prov_err["code"], "usage_error", "{prov_err}");
    assert_eq!(prov_err["exit_code"], 2, "{prov_err}");
    let prov_msg = prov_err["message"].as_str().unwrap_or("");
    assert!(
        prov_msg.contains("`dev_for`") && prov_msg.contains("`bundle_ids`"),
        "{prov_err}"
    );
    let prov_next = prov_err["next_command"].as_str().unwrap_or("");
    assert!(
        prov_next.starts_with("xcloom_provision ") && prov_next.contains("\"dev_for\""),
        "{prov_err}"
    );

    // Raised by a handler for an argument only one action needs.
    let handler = crate::mcp_server::tool_call_result(
        "xcloom_sim",
        &json!({}),
        Err(anyhow::anyhow!("xcloom_sim(lease_renew) requires `udid`")),
    );
    let error = result_error(&handler);
    assert_eq!(error["code"], "usage_error");
    assert_eq!(error["exit_code"], 2);
    assert_eq!(
        error["next_command"],
        r#"xcloom_sim {"action":"lease_renew","udid":"<udid>"}"#
    );

    let unknown = crate::mcp_server::handle_mcp_request(
        &call("xcloom_merge", json!({"action": "pbxproj", "actoin": 1})),
        &tools,
    )
    .await
    .unwrap();
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
}

/// An `action` outside the schema enum is answered with -32602, the valid list and the closest
/// value, before the handler runs (it used to reach the handler and come back as a
/// `runtime_error` that pointed at `xcloom doctor`).
#[test]
fn unknown_action_is_rejected_with_the_valid_values_and_the_closest_one() {
    let m = rejected_before_dispatch("xcloom_merge", json!({"action": "pbxprog"}));
    assert!(
        m.contains("`action` has no value `pbxprog` (did you mean `pbxproj`?)"),
        "{m}"
    );
    assert!(
        m.contains(
            "valid values: pbxproj, xcstrings, verify, check_migrations, install_git_driver"
        ),
        "{m}"
    );
    let m = rejected_before_dispatch("xcloom_sim", json!({"action": "zzzzzzzzzz"}));
    assert!(
        m.contains("`action` has no value `zzzzzzzzzz`; valid values: status,"),
        "{m}"
    );
    let m = rejected_before_dispatch("xcloom_build", json!({"action": "bisekt"}));
    assert!(m.contains("did you mean `bisect`"), "{m}");
}

/// Spellings the handlers have always taken still work: case and `-`/`_` differences are
/// rewritten to the schema value, an empty action is left to the handler, actions a handler
/// runs without listing them pass, and other enum properties keep their handler aliases.
#[test]
fn accepted_action_spellings_and_other_enum_aliases_still_pass() {
    let tools = mcp_tools_schema();
    for (tool, args, action) in [
        (
            "xcloom_merge",
            json!({"action": "Pbxproj"}),
            Some("pbxproj"),
        ),
        (
            "xcloom_toolchain",
            json!({"action": "setup-script"}),
            Some("setup_script"),
        ),
        (
            "xcloom_verify",
            json!({"action": "diff-ipa"}),
            Some("diff_ipa"),
        ),
        (
            "xcloom_feel",
            json!({"action": "build_sancov_rt"}),
            Some("build_sancov_rt"),
        ),
        (
            "xcloom_sandbox",
            json!({"action": "scenario"}),
            Some("scenario"),
        ),
        ("xcloom_disk", json!({"action": "audit"}), Some("audit")),
        ("xcloom_sim", json!({"action": ""}), Some("")),
        (
            "xcloom_sim",
            json!({"action": "status", "button": "crown"}),
            Some("status"),
        ),
        ("xcloom_build", json!({"platform": "iphonesimulator"}), None),
    ] {
        let mut map = args.as_object().unwrap().clone();
        super::normalize_tool_args(&tools, tool, &mut map)
            .unwrap_or_else(|e| panic!("{tool} {args}: {e}"));
        assert_eq!(
            map.get("action").and_then(Value::as_str),
            action,
            "{tool} {args}"
        );
    }
}

#[test]
fn unknown_tool_names_the_closest_tool() {
    let tools = mcp_tools_schema();
    for (name, want) in [
        (
            "xcloom_bulid",
            "Unknown tool: xcloom_bulid (did you mean `xcloom_build`?)",
        ),
        (
            "xcloom_preflite",
            "Unknown tool: xcloom_preflite (did you mean `xcloom_preflight`?)",
        ),
        (
            "nonsense_entirely_unrelated",
            "Unknown tool: nonsense_entirely_unrelated",
        ),
    ] {
        let msg = json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": name, "arguments": {}}});
        match crate::mcp_server::classify_message(&msg, &tools, crate::mcp_server::McpProfile::Full)
        {
            crate::mcp_server::Incoming::Respond(v) => {
                assert_eq!(v["error"]["code"], -32602, "{v}");
                assert_eq!(v["error"]["message"], want);
            }
            other => panic!("{name}: expected -32602, got {other:?}"),
        }
    }
}

#[test]
fn method_aliases_are_canonical_and_typos_name_the_closest_method() {
    let tools = mcp_tools_schema();
    let mut map = json!({"target": "x.ipa", "method": "Release-Testing"})
        .as_object()
        .unwrap()
        .clone();
    super::normalize_tool_args(&tools, "xcloom_preflight", &mut map).unwrap();
    assert_eq!(map["method"], "ad-hoc");
    let m = rejected_before_dispatch(
        "xcloom_preflight",
        json!({"target": "x.ipa", "method": "adhok"}),
    );
    assert!(
        m.contains("unknown distribution method 'adhok' (did you mean 'ad-hoc'?)"),
        "{m}"
    );
}
