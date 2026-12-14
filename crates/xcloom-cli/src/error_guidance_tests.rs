use super::*;
use crate::output::{
    error_exit_code, finish_json_text, json_error_document, render_cli_error_json, CliError,
};
use clap::{CommandFactory, FromArgMatches, Parser};
use serde_json::{json, Value};
use std::ffi::OsString;

/// The `error` object `xcloom <command> --json` prints for `err`, built the way `main` does.
fn cli_error(err: &anyhow::Error, command: &str) -> Value {
    printed_error(render_cli_error_json(err, error_exit_code(err)), command)
}

/// The `error` object of `doc` once it has gone through `emit_json_line`.
fn printed_error(doc: Value, command: &str) -> Value {
    let text = finish_json_text(serde_json::to_string_pretty(&doc).unwrap(), Some(command));
    serde_json::from_str::<Value>(&text).unwrap()["error"].clone()
}

/// The `error` object of the JSON text item of an MCP error result for `tool`.
fn mcp_error(tool: &str, err: anyhow::Error) -> Value {
    let result = crate::mcp_server::tool_call_result(tool, &json!({}), Err(err));
    assert_eq!(result["isError"], true);
    let items = result["content"].as_array().unwrap();
    let doc = items
        .iter()
        .filter_map(|i| i["text"].as_str())
        .find_map(|t| serde_json::from_str::<Value>(t).ok())
        .expect("an MCP error result carries the JSON error document");
    assert_eq!(doc["ok"], false);
    doc["error"].clone()
}

/// The guidance fields (`summary`, `likely_cause`, `next_command`, `available_schemes`).
fn fields(error: &Value) -> Value {
    json!({
        "summary": error["summary"],
        "likely_cause": error["likely_cause"],
        "next_command": error["next_command"],
        "available_schemes": error["available_schemes"],
    })
}

/// An `xcloom ...` suggestion must parse with the real CLI, so a misspelled flag fails here.
fn assert_parses(next: &str) {
    if !next.starts_with("xcloom ") {
        return;
    }
    static CLI_CMD: std::sync::OnceLock<clap::Command> = std::sync::OnceLock::new();
    let words = shlex::split(next).unwrap_or_else(|| panic!("not shell words: {next}"));
    let cmd = CLI_CMD.get_or_init(crate::Cli::command);
    let matches = match cmd.clone().try_get_matches_from(&words) {
        Ok(m) => m,
        Err(e) => panic!("next_command `{next}` does not parse: {e}"),
    };
    if let Err(e) = crate::Cli::from_arg_matches(&matches) {
        panic!("next_command `{next}` does not convert to Cli: {e}");
    }
}

fn argv(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// The `--json` error of a command line clap rejects, built the way `main` does.
fn usage_error(args: &[&str]) -> Value {
    let argv = argv(args);
    let e = match crate::Cli::try_parse_from(&argv) {
        Err(e) => e,
        Ok(_) => panic!("{args:?} parsed"),
    };
    let facts = ErrorFacts {
        next_command: Some(crate::usage_hints::usage_next_command(&e, &argv)),
        ..Default::default()
    };
    let message = e.render().to_string();
    let doc = json_error_document("usage_error", &message, crate::output::EXIT_USAGE, &facts);
    printed_error(doc, "build")
}

const RECORDED_SCHEME_MESSAGE: &str = "scheme 'NoSuchScheme' not found in BenchShowcase.xcodeproj (available schemes: BenchShowcase; targets: BenchShowcase, BenchShowcaseTests, BenchShowcaseUITests)";
const RECORDED_CLT_MESSAGE: &str = "xcodebuild failed:\nxcode-select: error: tool 'xcodebuild' requires Xcode, but active developer directory '/Library/Developer/CommandLineTools' is a command line tools instance";
const RECORDED_SIGNING_MESSAGE: &str = "xcodebuild failed:\n/work/BenchShowcase.xcodeproj: error: \"BenchShowcase\" requires a provisioning profile. Select a provisioning profile in the Signing & Capabilities editor. (in target 'BenchShowcase' from project 'BenchShowcase')";
const RECORDED_UDID_MESSAGE: &str = "simctl spawn log show failed on 11111111-2222-4333-8444-555555555555 (exit Some(148)): Invalid device: 11111111-2222-4333-8444-555555555555";

fn hot_abi_change_error() -> anyhow::Error {
    let resp: crate::hot_reload_cli::HotReloadResponse = serde_json::from_value(json!({
        "ok": false, "ms": 12.0, "screenshot_path": null, "visible_text": [], "diagnostics": [],
        "fallback_rebuilt": false,
        "reason": "stored property layout changed in 'App/Model.swift' (target 'App')",
    }))
    .unwrap();
    crate::hot_reload_cli::hot_reload_outcome(&resp)
        .1
        .unwrap_err()
}

#[test]
fn high_frequency_failures_name_cause_and_a_runnable_next_command() {
    let empty = tempfile::tempdir().unwrap();
    let no_project =
        crate::project_detect::require_local_project(empty.path(), None, "build").unwrap_err();
    let no_booted =
        crate::diag_cli::select_booted_sim_udid_with(&[], 0, None, |_| Ok(None), |_| false)
            .unwrap_err();
    let cases: Vec<(&str, Value, &str, &str, &[&str])> = vec![
        (
            "missing project",
            cli_error(&no_project, "build"),
            "project_not_found",
            "xcloom build --repo <path/to/App>",
            &[],
        ),
        (
            "misspelled platform",
            usage_error(&["xcloom", "build", "--platform", "ios-simualtor", "--json"]),
            "usage_error",
            "xcloom build --platform ios-simulator --json",
            &[],
        ),
        (
            "unknown scheme",
            cli_error(
                &xcloom_direct::DirectInvalidInputError::unknown_scheme(RECORDED_SCHEME_MESSAGE)
                    .into(),
                "build",
            ),
            "scheme_not_detected",
            "xcloom build --scheme BenchShowcase",
            &["BenchShowcase"],
        ),
        (
            "Xcode not selected",
            cli_error(&CliError::err("build_failed", RECORDED_CLT_MESSAGE), "build"),
            "build_failed",
            "sudo xcode-select -s /Applications/Xcode.app/Contents/Developer",
            &[],
        ),
        (
            "signing missing",
            cli_error(&CliError::err("build_failed", RECORDED_SIGNING_MESSAGE), "build"),
            "build_failed",
            "xcloom provision --bundle-id <BUNDLE_ID> --profile-type ios-app-development --team-id <TEAM_ID>",
            &[],
        ),
        (
            "hot reload ABI change",
            cli_error(&hot_abi_change_error(), "hot"),
            "build_failed",
            "xcloom run",
            &[],
        ),
        (
            "not logged in",
            cli_error(
                &xcloom_core::config::LoginRequired::new("not logged in (run `xcloom login`)").into(),
                "status",
            ),
            "XCLOOM-CLOUD-LOGIN-REQUIRED",
            "xcloom login",
            &[],
        ),
        (
            "no booted simulator",
            cli_error(&no_booted, "logs"),
            "no_booted_simulator",
            "xcloom sim boot",
            &[],
        ),
        (
            "unknown simulator UDID",
            cli_error(&anyhow::anyhow!("{RECORDED_UDID_MESSAGE}"), "logs"),
            "runtime_error",
            "xcloom sim list",
            &[],
        ),
    ];
    for (name, error, code, next, schemes) in cases {
        assert_eq!(error["code"], code, "{name}: {error:#}");
        for key in ["message", "summary", "likely_cause", "next_command"] {
            let value = error[key].as_str().unwrap_or("");
            assert!(!value.trim().is_empty(), "{name}: empty {key}: {error:#}");
        }
        assert!(
            !error["summary"].as_str().unwrap().contains('\n'),
            "{name}: summary is one line"
        );
        assert_eq!(error["next_command"], next, "{name}: {error:#}");
        assert_parses(next);
        let listed: Vec<&str> = error["available_schemes"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert_eq!(listed, schemes, "{name}: {error:#}");
        assert!(error["exit_code"].is_i64(), "{name}: exit_code kept");
    }
}

#[test]
fn summaries_and_causes_say_what_happened_and_why() {
    let clt = cli_error(
        &CliError::err("build_failed", RECORDED_CLT_MESSAGE),
        "build",
    );
    assert_eq!(
        clt["summary"],
        "xcodebuild failed: xcode-select: error: tool 'xcodebuild' requires Xcode, but active developer directory '/Library/Developer/CommandLineTools' is a command line tools instance"
    );
    assert_eq!(
        clt["likely_cause"],
        "xcodebuild cannot run because the Xcode license has not been accepted or xcode-select points to Command Line Tools instead of Xcode.app."
    );
    let login = cli_error(
        &xcloom_core::config::LoginRequired::new("not logged in (run `xcloom login`)").into(),
        "status",
    );
    assert_eq!(login["summary"], "not logged in (run `xcloom login`)");
}

#[test]
fn scheme_suggestion_follows_the_command_that_failed() {
    let err = || -> anyhow::Error {
        xcloom_direct::DirectInvalidInputError::unknown_scheme(RECORDED_SCHEME_MESSAGE).into()
    };
    assert_eq!(
        cli_error(&err(), "test")["next_command"],
        "xcloom test --scheme BenchShowcase"
    );
    // A command without --scheme still gets a runnable build command.
    assert_eq!(
        cli_error(&err(), "doctor")["next_command"],
        "xcloom build --scheme BenchShowcase"
    );
    // Names with spaces are quoted for the shell.
    let spaced = CliError::with_facts(
        "scheme_not_detected",
        "could not pick a scheme for App.xcodeproj: 2 app schemes. Pass --scheme <name>",
        ErrorFacts {
            available_schemes: vec!["Food Truck".into(), "Food Truck Admin".into()],
            ..Default::default()
        },
    );
    let error = cli_error(&spaced, "init");
    assert_eq!(error["next_command"], "xcloom init --scheme 'Food Truck'");
    assert_parses(error["next_command"].as_str().unwrap());
    assert_eq!(
        error["available_schemes"],
        json!(["Food Truck", "Food Truck Admin"])
    );
}

#[test]
fn project_not_found_names_a_project_one_level_down() {
    let root = tempfile::tempdir().unwrap();
    let app = root.path().join("MyApp");
    std::fs::create_dir_all(app.join("App.xcodeproj")).unwrap();
    std::fs::write(app.join("App.xcodeproj/project.pbxproj"), "{}").unwrap();
    std::fs::create_dir_all(root.path().join("node_modules/dep/Example.xcodeproj")).unwrap();
    let err = crate::project_detect::require_local_project(root.path(), None, "test").unwrap_err();
    let error = cli_error(&err, "test");
    let next = error["next_command"].as_str().unwrap();
    let words = shlex::split(next).unwrap();
    assert_eq!(&words[..3], ["xcloom", "test", "--repo"], "{next}");
    assert_eq!(std::path::Path::new(&words[3]), app, "{next}");
    assert_parses(next);
}

#[test]
fn usage_errors_suggest_the_corrected_command_or_its_help() {
    // A misspelled flag: clap's suggestion replaces it.
    let flag = usage_error(&["xcloom", "build", "--shceme", "App"]);
    assert_eq!(flag["next_command"], "xcloom build --scheme App");
    // An xcodebuild-style command line: xcloom's own translation.
    let xcb = usage_error(&["xcloom", "build", "-scheme", "App"]);
    assert_eq!(xcb["next_command"], "xcloom build --scheme App");
    // No suggestion: the help of the subcommand that rejected it.
    let none = usage_error(&["xcloom", "build", "--platform", "android"]);
    assert_eq!(none["next_command"], "xcloom build --help");
    for e in [&flag, &xcb, &none] {
        assert_parses(
            e["next_command"]
                .as_str()
                .unwrap()
                .trim_end_matches(" --help"),
        );
    }
}

#[test]
fn unknown_errors_still_get_a_cause_and_a_next_step() {
    let error = cli_error(
        &anyhow::anyhow!("something nobody has seen before"),
        "build",
    );
    assert_eq!(error["code"], "runtime_error");
    assert_eq!(error["next_command"], FALLBACK_COMMAND);
    assert!(!error["likely_cause"].as_str().unwrap().is_empty());

    // A code the catalog does not know (an object written by hand elsewhere) is still completed.
    let mut obj = json!({"code": "made_up_code", "message": "x"});
    assert!(complete_error_object(obj.as_object_mut().unwrap(), None));
    assert_eq!(obj["likely_cause"], UNKNOWN_CAUSE);
    assert_eq!(obj["next_command"], FALLBACK_COMMAND);
    assert_eq!(obj["summary"], "x");

    // Fields a site already set are kept, and objects that are not errors are left alone.
    let mut set =
        json!({"code": "usage_error", "message": "m", "next_command": "xcloom build --help"});
    complete_error_object(set.as_object_mut().unwrap(), Some("test"));
    assert_eq!(set["next_command"], "xcloom build --help");
    let mut empty = json!({});
    assert!(!complete_error_object(empty.as_object_mut().unwrap(), None));
    assert_eq!(empty, json!({}));
}

#[test]
fn hand_built_error_objects_are_completed_when_printed() {
    // Reports build their `error` object without an `anyhow::Error` (`json_status_document`).
    let doc = crate::output::json_status_document(
        json!({"checks": []}),
        Some(("test_failed", "2 of 40 tests failed")),
    );
    let error = printed_error(doc, "test");
    assert_eq!(error["next_command"], "xcloom test --only-failed");
    assert_parses("xcloom test --only-failed");
    // Success documents are not touched beyond `ok`.
    let ok = finish_json_text("{\"a\":1}".into(), Some("build"));
    assert_eq!(ok, "{\"a\":1,\"ok\":true}");
}

#[test]
fn zero_match_with_an_enumerated_spelling_guides_cli_and_mcp_to_the_exact_id() {
    let id = "CoreTests/ArrayTests/`keeps first`()";
    let doc = crate::output::json_status_document(
        json!({"executed":0, "failed":0, "suggested_test_id":id}),
        Some(("test_failed", "The selection matched 0 tests.")),
    );
    let cli = printed_error(doc.clone(), "test");
    let result =
        crate::mcp_server::tool_call_result("xcloom_test", &json!({}), Ok(doc.to_string()));
    let mcp: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(mcp["suggested_test_id"], id);
    assert_eq!(fields(&mcp["error"]), fields(&cli));
    let next = cli["next_command"].as_str().unwrap();
    assert!(next.contains("suggested_test_id") && next.contains("only_testing"));
    assert!(!next.contains("--only-failed"));
}

#[test]
fn retry_guidance_requires_a_failed_test_in_the_current_report() {
    for (executed, failed) in [(0, 0), (3, 0), (3, 1)] {
        let doc = crate::output::json_status_document(
            json!({"executed": executed, "failed": failed}),
            Some(("test_failed", "test command failed")),
        );
        let result =
            crate::mcp_server::tool_call_result("xcloom_test", &json!({}), Ok(doc.to_string()));
        assert_eq!(result["isError"], true);
        let mcp: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        let cli = printed_error(doc.clone(), "test");
        assert_eq!(fields(&mcp["error"]), fields(&cli));
        assert_eq!(cli["code"], "test_failed");
        if failed > 0 {
            assert_eq!(cli["next_command"], "xcloom test --only-failed");
            continue;
        }
        let next = cli["next_command"].as_str().unwrap();
        assert!(!next.contains("--only-failed"));
        assert!(next.contains("original test request"));
        if executed == 0 {
            assert!(cli["likely_cause"]
                .as_str()
                .unwrap()
                .contains("earlier run"));
        }
        let mut specific = doc;
        specific["error"]["next_command"] = json!("Fix the selected destination.");
        assert_eq!(
            printed_error(specific, "test")["next_command"],
            "Fix the selected destination."
        );
    }
}

#[test]
fn mcp_error_results_carry_the_same_fields_as_cli_json() {
    let scheme = || -> anyhow::Error {
        xcloom_direct::DirectInvalidInputError::unknown_scheme(RECORDED_SCHEME_MESSAGE).into()
    };
    let login = || -> anyhow::Error {
        xcloom_core::config::LoginRequired::new("not logged in (run `xcloom login`)").into()
    };
    let clt = || CliError::err("build_failed", RECORDED_CLT_MESSAGE);
    let empty = tempfile::tempdir().unwrap();
    let no_project =
        || crate::project_detect::require_local_project(empty.path(), None, "build").unwrap_err();
    let cases: [(&str, &str, &dyn Fn() -> anyhow::Error); 4] = [
        ("xcloom_build", "build", &scheme),
        ("xcloom_status", "status", &login),
        ("xcloom_build", "build", &clt),
        ("xcloom_build", "build", &no_project),
    ];
    for (tool, command, make) in cases {
        let cli = cli_error(&make(), command);
        let mcp = mcp_error(tool, make());
        assert_eq!(fields(&mcp), fields(&cli), "{tool}");
        assert_eq!(mcp["code"], cli["code"], "{tool}");
        assert_eq!(mcp["message"], cli["message"], "{tool}");
    }

    // The plain message stays the first text item, as before.
    let result = crate::mcp_server::tool_call_result("xcloom_status", &json!({}), Err(login()));
    assert_eq!(
        result["content"][0]["text"],
        "XCLOOM-CLOUD-LOGIN-REQUIRED: not logged in (run `xcloom login`)"
    );
}

#[test]
fn mcp_failed_reports_get_an_error_object() {
    // `xcloom_hot` reports a change it cannot patch in its document, without an `error` object.
    let report = json!({
        "ok": false, "ms": 3.0, "visible_text": [], "diagnostics": [], "fallback_rebuilt": false,
        "reason": "stored property layout changed in 'App/Model.swift' (target 'App')",
    });
    let result = crate::mcp_server::tool_call_result(
        "xcloom_hot",
        &json!({}),
        Ok(serde_json::to_string(&report).unwrap()),
    );
    assert_eq!(result["isError"], true);
    let doc: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    let mcp = &doc["error"];
    assert_eq!(mcp["code"], "build_failed");
    assert_eq!(mcp["next_command"], "xcloom run");
    // Same fields as `xcloom hot --reload --json` gives for the same failure.
    assert_eq!(
        fields(mcp),
        fields(&cli_error(&hot_abi_change_error(), "hot"))
    );

    // A successful report gets no error object.
    let ok =
        crate::mcp_server::tool_call_result("xcloom_hot", &json!({}), Ok("{\"ok\":true}".into()));
    let doc: Value = serde_json::from_str(ok["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(doc.get("error").is_none());
}

#[test]
fn first_sentence_skips_code_spans_and_abbreviations() {
    assert_eq!(first_sentence("One `a. B` two. Three."), "One `a. B` two.");
    assert_eq!(
        first_sentence("Use e.g. Xcode here. Next."),
        "Use e.g. Xcode here."
    );
    assert_eq!(first_sentence("no stop here"), "no stop here");
    assert_eq!(summary_line("c", "\n\n"), "c: the command failed");
    let long = "x".repeat(400);
    assert_eq!(
        summary_line("c", &long).chars().count(),
        MAX_SUMMARY_CHARS + 3
    );
}

/// An MCP call that leaves out a required argument names the argument and gives the call with
/// it filled in (allowed values from the schema), not the generic `xcloom doctor`.
#[test]
fn missing_mcp_argument_names_it_and_gives_the_call_to_make() {
    let merge = mcp_error(
        "xcloom_merge",
        anyhow::anyhow!("xcloom_merge requires `action`"),
    );
    assert_eq!(
        merge["likely_cause"],
        "The call left out `action`, which `xcloom_merge` needs."
    );
    let next = merge["next_command"].as_str().unwrap();
    let (tool, args) = next.split_once(' ').unwrap();
    assert_eq!(tool, "xcloom_merge");
    let args: Value = serde_json::from_str(args).unwrap();
    // Allowed values read as a placeholder to choose from, like `<udid>` below.
    let allowed = args["action"].as_str().unwrap();
    let choices = allowed
        .strip_prefix('<')
        .and_then(|a| a.strip_suffix('>'))
        .unwrap_or_else(|| panic!("not a placeholder: {next}"));
    assert!(choices.split('|').any(|v| v == "pbxproj"), "{next}");

    let sim = mcp_error(
        "xcloom_sim",
        anyhow::anyhow!("xcloom_sim(lease_renew) requires `udid`"),
    );
    let next = sim["next_command"].as_str().unwrap();
    assert_eq!(
        next,
        r#"xcloom_sim {"action":"lease_renew","udid":"<udid>"}"#
    );
    assert!(sim["likely_cause"]
        .as_str()
        .unwrap()
        .contains("action `lease_renew`"));

    // Messages that only look similar keep the catalog guidance.
    for message in [
        "XCLOOM-DIRECT-SIGNING: `p12_password` / `p12_password_env` requires `p12` to be provided",
        "`xcloom hot` requires `--engine auto` or `--engine direct`",
    ] {
        assert_eq!(MissingArgument::parse(message), None, "{message}");
    }
}

/// Every catalog step that starts like a command (a lower-case program name) is one
/// `next_command` may return, so it must run as-is: shell words without a prose note in
/// parentheses, and for `xcloom ...` a command line the real CLI parses once placeholders are
/// filled in. The `next_command` picked for each rule's own example line obeys the same rule.
#[test]
fn every_catalog_command_runs_as_is() {
    let fill = |cmd: &str| cmd.replace(['<', '>'], "");
    let mut checked = 0;
    let mut parsed_cache = std::collections::HashSet::new();
    for example in xcloom_core::explain::catalog_example_lines() {
        let report = xcloom_core::explain::explain_error_text(example, None);
        for d in &report.diagnoses {
            for step in &d.suggested_commands {
                if !step.starts_with(|c: char| c.is_ascii_lowercase()) {
                    continue;
                }
                assert!(
                    is_command(step),
                    "{}: `{step}` starts like a command but is not runnable shell words",
                    d.id
                );
                let filled = fill(step);
                if parsed_cache.insert(filled.clone()) {
                    assert_parses(&filled);
                }
                checked += 1;
            }
        }
        let next = guidance("runtime_error", example, &ErrorFacts::default(), None).next_command;
        if next.starts_with(|c: char| c.is_ascii_lowercase()) {
            assert!(is_command(&next), "`{next}` for `{example}`");
            let filled = fill(&next);
            if parsed_cache.insert(filled.clone()) {
                assert_parses(&filled);
            }
        }
    }
    assert!(checked > 150, "only {checked} catalog commands checked");
}

#[test]
fn prose_notes_in_parentheses_are_not_commands() {
    for prose in [
        "xcloom init --force (overwrite it)",
        "xcloom init (without --merge-drivers)",
        "git commit -am \"<message>\" (or git stash push -u)",
        "xcloom build \"unterminated",
        "Run the quoted git command yourself",
    ] {
        assert!(!is_command(prose), "{prose}");
    }
    for cmd in [
        "xcloom init --force",
        "git commit -am \"<message> (draft)\"",
        "xcloom sim tree --query 'Button(\"OK\")'",
        "xcrun nm -m <path/to/library> | grep <symbol>",
    ] {
        assert!(is_command(cmd), "{cmd}");
    }
}

/// `dev`, `lsp`, `bench` and `hot` raise `project_not_found` from `require_local_project` like
/// `build` does, so an empty directory gets the same runnable `--repo` suggestion.
#[test]
fn project_not_found_suggests_repo_for_every_project_command() {
    let empty = tempfile::tempdir().unwrap();
    for cmd in PROJECT_COMMANDS {
        let err =
            crate::project_detect::require_local_project(empty.path(), None, cmd).unwrap_err();
        let error = cli_error(&err, cmd);
        assert_eq!(error["code"], "project_not_found", "{cmd}");
        let next = error["next_command"].as_str().unwrap();
        assert_eq!(next, format!("xcloom {cmd} --repo <path/to/App>"));
        assert_parses(&next.replace(['<', '>'], ""));
    }
    assert!(!UNKNOWN_CAUSE.contains("catalog"), "{UNKNOWN_CAUSE}");
}

/// A `--repo` that does not exist is `repo_not_found` naming the path, with the same command
/// to rerun, never a bare `No such file or directory` with `xcloom doctor`.
#[test]
fn missing_repo_dir_is_repo_not_found_with_the_command_to_rerun() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("nonexistent/dir");
    let err = crate::project_detect::resolve_repo_dir(&missing).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "repo_not_found");
    assert_eq!(error_exit_code(&err), 1);
    for cmd in ["build", "test", "hot", "dev", "bench"] {
        let error = cli_error(&err, cmd);
        let message = error["message"].as_str().unwrap();
        assert!(
            message.starts_with(&format!("no directory at {}", missing.display())),
            "{message}"
        );
        assert!(!message.contains("os error"), "{message}");
        let next = error["next_command"].as_str().unwrap();
        assert_eq!(next, format!("xcloom {cmd} --repo <path/to/App>"));
        assert_parses(&next.replace(['<', '>'], ""));
    }
    let file = root.path().join("App.swift");
    std::fs::write(&file, "").unwrap();
    let err = crate::project_detect::resolve_repo_dir(&file).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "invalid_repo");
    assert_eq!(
        cli_error(&err, "build")["next_command"],
        "xcloom build --repo <path/to/App>"
    );
    assert_eq!(
        crate::project_detect::resolve_repo_dir(root.path()).unwrap(),
        std::fs::canonicalize(root.path()).unwrap()
    );
}

/// A bad `.xcloom.json` value is reported like a bad flag value: `invalid_config`, exit code 2,
/// the file, field, value and valid values in the message, and the edit to make next.
#[test]
fn invalid_config_value_is_a_usage_error_naming_the_field() {
    let repo = tempfile::tempdir().unwrap();
    let path = repo.path().join(".xcloom.json");
    std::fs::write(&path, r#"{"platform": "iphone"}"#).unwrap();
    let err = xcloom_core::config::XCLoomRepoConfig::load_optional(repo.path()).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "invalid_config");
    assert_eq!(error_exit_code(&err), 2);
    let error = cli_error(&err, "build");
    assert_eq!(error["exit_code"], 2);
    let message = error["message"].as_str().unwrap();
    for part in [
        path.display().to_string().as_str(),
        "invalid `platform`",
        "'iphone'",
        "did you mean 'ios'",
        "valid platforms: ios, ios-simulator",
    ] {
        assert!(message.contains(part), "missing {part:?}: {message}");
    }
    let next = error["next_command"].as_str().unwrap();
    assert_eq!(
        next,
        format!("Set `platform` to \"ios\" in {}", path.display()),
        "the exact edit, without the prose"
    );
    let cause = error["likely_cause"].as_str().unwrap();
    assert!(
        cause.contains("`platform`") && cause.contains("'iphone'"),
        "{cause}"
    );
    assert!(!cause.contains("xcloom init"), "{cause}");
}

/// A `.xcloom.json` that is not JSON gets a command to run as-is in `next_command`
/// (`xcloom init --force --repo <dir>`), and the explanation in `likely_cause`.
#[test]
fn broken_config_json_gets_a_runnable_next_command() {
    let repo = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join(".xcloom.json"), r#"{"platform": "#).unwrap();
    let err = xcloom_core::config::XCLoomRepoConfig::load_optional(repo.path()).unwrap_err();
    let error = cli_error(&err, "build");
    let next = error["next_command"].as_str().unwrap();
    let words = shlex::split(next).unwrap();
    assert_eq!(
        words[..4],
        ["xcloom", "init", "--force", "--repo"],
        "{next}"
    );
    assert_eq!(words[4], repo.path().display().to_string(), "{next}");
    let cause = error["likely_cause"].as_str().unwrap();
    assert!(cause.contains("is not valid JSON at line 1"), "{cause}");
    // The command parses as a real `xcloom init` invocation.
    crate::Cli::try_parse_from(&words).unwrap_or_else(|e| panic!("{next}: {e}"));
}

/// `init` in a folder with no project points at `xcloom init --repo`, and the long message's
/// summary ends at its first clause instead of mid-word at 240 characters.
#[test]
fn init_without_a_project_gets_init_repo_and_a_whole_summary() {
    let empty = tempfile::tempdir().unwrap();
    let message = format!(
        "no Xcode project found; {}. Run `xcloom init` in your app's directory or pass --repo <dir>",
        crate::project_detect::searched_description(empty.path())
    );
    assert!(message.chars().count() > MAX_SUMMARY_CHARS, "{message}");
    let error = cli_error(&CliError::err("project_not_found", message), "init");
    assert_eq!(error["next_command"], "xcloom init --repo <path/to/App>");
    assert_eq!(error["summary"], "no Xcode project found");
    assert_parses("xcloom init --repo App");
}

#[test]
fn long_summaries_end_at_a_clause_or_a_word_never_inside_one() {
    let long_word_tail = format!("{} {}", "word ".repeat(60).trim_end(), "x".repeat(30));
    for (text, want) in [
        ("short line", "short line".to_string()),
        (
            &*format!("first clause; {}", "y ".repeat(200)),
            "first clause".to_string(),
        ),
        (
            &*format!("e.g. this stays. {}", "z ".repeat(200)),
            "e.g. this stays".to_string(),
        ),
        (
            &*long_word_tail,
            format!("{}...", "word ".repeat(48).trim_end()),
        ),
    ] {
        let got = summary_line("runtime_error", text);
        assert_eq!(got, want, "{text}");
        assert!(got.chars().count() <= MAX_SUMMARY_CHARS + 3);
    }
}

/// A build that failed on compile errors points at the first error and at building again, not
/// at `xcloom doctor` (recorded from the audit's `fail1.json`).
#[test]
fn unreadable_bundle_resource_points_to_project_setup_for_cli_and_mcp() {
    for (code, command, prefix) in [
        ("build_failed", "build", ""),
        ("runtime_error", "test", "executing initial test pass: "),
    ] {
        let msg = format!("{prefix}reading bundle resource 'Assets/Required.plist' for target 'Sample': No such file or directory (os error 2)");
        let cli = cli_error(&CliError::err(code, &msg), command);
        let mcp = mcp_error(&format!("xcloom_{command}"), CliError::err(code, &msg));
        for error in [&cli, &mcp] {
            assert_eq!(error["code"], code);
            assert!(error["summary"]
                .as_str()
                .unwrap()
                .contains("Required.plist"));
            let next = error["next_command"].as_str().unwrap();
            assert!(
                next.contains("setup") && !next.contains("--engine"),
                "{next}"
            );
        }
        assert_eq!(fields(&cli), fields(&mcp));
    }
}

#[test]
fn compile_errors_point_at_the_first_error_and_xcloom_build() {
    let doc = json!({
        "ok": false,
        "status": "failed",
        "diagnostics": [
            {"severity": "warning", "file": "App/A.swift", "line": 3, "column": 1, "message": "unused"},
            {"severity": "error", "file": "App/StaticFormView.swift", "line": 89, "column": 1,
             "message": "expected expression after operator"},
            {"severity": "error", "file": "App/StaticFormView.swift", "line": 87, "column": 18,
             "message": "cannot convert value of type 'String' to specified type 'Int'"},
        ],
        "error": {"code": "build_failed", "exit_code": 1,
                  "message": "swiftc (BenchShowcase) failed (exit 1):\nApp/StaticFormView.swift:89:1: error: expected expression after operator"},
    });
    for (command, next) in [
        ("build", "xcloom build"),
        ("run", "xcloom run"),
        ("hot", "xcloom build"),
    ] {
        let error = printed_error(doc.clone(), command);
        assert_eq!(error["next_command"], next, "{command}");
        assert_eq!(
            error["likely_cause"], "2 compile errors; first at App/StaticFormView.swift:89:1",
            "{command}"
        );
    }
    // Without located compile errors the catalog still decides.
    let mut no_diags = doc.clone();
    no_diags["diagnostics"] = json!([]);
    let error = printed_error(no_diags, "build");
    assert_ne!(error["likely_cause"], json!(null));
    assert!(!error["likely_cause"]
        .as_str()
        .unwrap()
        .contains("compile errors;"));
}

/// `hot --reload` with no running app: code `no_booted_simulator` and `xcloom run`.
#[test]
fn hot_reload_without_a_running_app_says_run_it_first() {
    let reason = crate::hot_reload_cli::pick_reload_simulator(None, &[]).unwrap_err();
    let resp: crate::hot_reload_cli::HotReloadResponse = serde_json::from_value(json!({
        "ok": false, "ms": 3.0, "screenshot_path": null, "visible_text": [], "diagnostics": [],
        "fallback_rebuilt": false, "reason": reason,
    }))
    .unwrap();
    let err = crate::hot_reload_cli::hot_reload_outcome(&resp)
        .1
        .unwrap_err();
    let error = cli_error(&err, "hot");
    assert_eq!(error["code"], "no_booted_simulator");
    assert_eq!(error["next_command"], "xcloom run");
    assert!(error["likely_cause"]
        .as_str()
        .unwrap()
        .contains("running app"));
}

/// `preflight` on a missing path or a file it cannot read: a precise code and the command
/// shape, never `xcloom doctor`.
#[test]
fn preflight_input_errors_get_precise_codes() {
    let dir = tempfile::tempdir().unwrap();
    let txt = dir.path().join("notes.txt");
    std::fs::write(&txt, "x").unwrap();
    for (target, code) in [
        (dir.path().join("missing.ipa"), "input_file_not_found"),
        (txt, "invalid_input"),
    ] {
        let err = xcloom_pack::preflight_artifact(&target, "app-store").unwrap_err();
        let error = cli_error(&err, "preflight");
        assert_eq!(error["code"], code, "{error}");
        assert_eq!(error["next_command"], "xcloom preflight <path/to/App.ipa>");
        assert_ne!(error["likely_cause"], json!(null));
    }
    // An MCP or `ci` caller's misspelled method is checked before the target is read.
    let err = xcloom_pack::preflight_artifact(dir.path(), "adhok").unwrap_err();
    assert_eq!(crate::output::error_code(&err), "usage_error");
    assert!(err.to_string().contains("did you mean 'ad-hoc'"), "{err}");
}

/// Misspelled `--method` and `--engine` values are clap usage errors (exit 2) that name the
/// closest value, before anything runs.
#[test]
fn method_and_engine_typos_are_usage_errors() {
    for (args, needle) in [
        (
            &["xcloom", "preflight", "--method", "adhok", "App.ipa"][..],
            "ad-hoc",
        ),
        (&["xcloom", "build", "--engine", "direkt"][..], "direct"),
        (
            &["xcloom", "hot", "--engine", "xcodebuild"][..],
            "[possible values: auto, direct]",
        ),
    ] {
        let err = match crate::Cli::try_parse_from(args) {
            Err(e) => e,
            Ok(_) => panic!("{args:?} parsed"),
        };
        assert_eq!(err.exit_code(), 2, "{args:?}");
        let text = err.render().to_string();
        assert!(text.contains(needle), "{args:?}: {text}");
    }
    for ok in [
        &[
            "xcloom",
            "preflight",
            "--method",
            "Release-Testing",
            "App.ipa",
        ][..],
        &[
            "xcloom",
            "preflight",
            "--method",
            "app-store-strict",
            "App.ipa",
        ][..],
        &["xcloom", "build", "--engine", "Direct"][..],
    ] {
        crate::Cli::try_parse_from(ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
    }
}

/// `--remote-cas-required` failures: their own code, a credential-free message, and a next
/// command that builds without the requirement.
#[test]
fn required_remote_cache_failure_has_its_own_code_and_next_command() {
    let err = anyhow::Error::new(xcloom_worker::RemoteCacheUnreachable {
        base_url: "https://ci:hunter2@cache.example".into(),
        reason: "Connection refused (os error 61)".into(),
    })
    .context("direct build");
    let error = cli_error(&err, "build");
    assert_eq!(error["code"], "remote_cache_unreachable");
    assert_eq!(error["exit_code"], 1);
    assert_eq!(error["next_command"], "xcloom build");
    let text = error.to_string();
    assert!(!text.contains("hunter2"), "{text}");
    assert!(text.contains("https://<redacted>@cache.example"), "{text}");
}

/// URL credentials never reach a printed error object, whichever path built the message.
#[test]
fn url_credentials_are_redacted_in_printed_errors() {
    let err = anyhow::anyhow!(
        "GET https://u:s3cret@cache.example/v1/direct-cas/manifest/x: error sending request"
    );
    let error = cli_error(&err, "build");
    assert!(!error.to_string().contains("s3cret"), "{error}");
    let doc = json!({"ok": false, "error": {"code": "build_failed",
        "message": "GET https://u:s3cret@cache.example/x failed"}});
    let error = printed_error(doc, "build");
    assert!(!error.to_string().contains("s3cret"), "{error}");
}

/// A site's own `next_command` and `likely_cause` lose URL credentials too, also when the error
/// object already has every guidance field (nothing to add, but the redaction still changes it).
#[test]
fn url_credentials_are_redacted_in_site_next_command_and_likely_cause() {
    let doc = json!({"ok": false, "error": {"code": "usage_error",
        "message": "relay failed",
        "summary": "Relay upload failed.",
        "likely_cause": "https://u:s3cret@relay.example refused the upload",
        "next_command": "xcloom preview --relay-url https://u:s3cret@relay.example"}});
    let error = printed_error(doc, "preview");
    assert!(!error.to_string().contains("s3cret"), "{error}");
    assert_eq!(
        error["next_command"],
        "xcloom preview --relay-url https://<redacted>@relay.example"
    );
    assert_eq!(
        error["likely_cause"],
        "https://<redacted>@relay.example refused the upload"
    );
}

/// The text-mode `Hint:` for a required remote cache is not the login advice of a refused
/// connection: the error is explained by its own entry, so no footer is added.
#[test]
fn required_remote_cache_failure_gets_no_whoami_hint() {
    let err = anyhow::Error::new(xcloom_worker::RemoteCacheUnreachable {
        base_url: "http://127.0.0.1:9".into(),
        reason: "tcp connect error: Connection refused (os error 61)".into(),
    });
    let message = crate::output::render_error_message(&err);
    let footer = crate::explain_cli::format_cli_error_footer(&message, "remote_cache_unreachable");
    assert!(footer.is_none(), "{footer:?}");
}

#[test]
fn preview_quota_exceeded_suggests_cloudflare_tunnel_and_insufficient_scope_suggests_whoami() {
    let quota_body = json!({
        "code": "preview_quota_exceeded",
        "detail": "Monthly hosted preview limit reached (10/10). It resets on the 1st (00:00 UTC). Drop `--persist` and run `xcloom preview --tunnel cloudflare` to serve OTA installs via a local cloudflared tunnel without using hosted preview quota."
    })
    .to_string();
    let quota_err = crate::cloud_auth::format_cloud_http_error(
        "POST /v1/previews",
        reqwest::StatusCode::PAYMENT_REQUIRED,
        &quota_body,
    );
    let quota_json = cli_error(&quota_err, "preview");
    assert_eq!(quota_json["code"], "preview_quota_exceeded");
    assert_eq!(
        quota_json["next_command"], "xcloom preview --tunnel cloudflare",
        "{quota_json:#}"
    );
    assert!(
        quota_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("xcloom preview --tunnel cloudflare"),
        "{quota_json:#}"
    );
    assert_parses(quota_json["next_command"].as_str().unwrap());

    // Even when a server omits prose detail, code-based classification still suggests cloudflare.
    let bare_quota_body = json!({ "code": "preview_quota_exceeded", "detail": "" }).to_string();
    let bare_quota_err = crate::cloud_auth::format_cloud_http_error(
        "POST /v1/previews",
        reqwest::StatusCode::PAYMENT_REQUIRED,
        &bare_quota_body,
    );
    let bare_quota_json = cli_error(&bare_quota_err, "preview");
    assert_eq!(
        bare_quota_json["next_command"],
        "xcloom preview --tunnel cloudflare"
    );

    let scope_body = json!({
        "code": "insufficient_scope",
        "detail": "credential lacks the capability this endpoint needs (BillingRead)"
    })
    .to_string();
    let scope_err = crate::cloud_api::api_error(
        "GET /v1/billing/summary",
        reqwest::StatusCode::FORBIDDEN,
        &scope_body,
    );
    let scope_json = cli_error(&scope_err, "usage");
    assert_eq!(scope_json["code"], "insufficient_scope", "{scope_json:#}");
    assert_eq!(
        scope_json["next_command"], "xcloom whoami",
        "{scope_json:#}"
    );
    assert!(
        scope_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("BillingRead"),
        "{scope_json:#}"
    );
    assert_parses(scope_json["next_command"].as_str().unwrap());
}

#[test]
fn incomplete_retry_points_to_the_pending_configuration_for_cli_and_mcp() {
    let doc = crate::output::json_status_document(
        json!({
            "executed": 3, "passed": 3, "failed": 0,
            "report_incomplete": "Plan inputs changed.",
            "flake_report": {"failed_configurations": {"Tests/Counts/testDisplay": ["Users"]}}
        }),
        Some(("test_report_incomplete", "Plan inputs changed.")),
    );
    let result =
        crate::mcp_server::tool_call_result("xcloom_test", &json!({}), Ok(doc.to_string()));
    let mcp: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    let cli = printed_error(doc, "test");
    assert_eq!(result["isError"], true);
    assert_eq!(fields(&mcp["error"]), fields(&cli));
    assert!(cli["next_command"]
        .as_str()
        .unwrap()
        .contains("original test plan"));
    assert!(!cli.to_string().contains("TIMEOUT"));
    let missing = printed_error(
        crate::output::json_status_document(
            json!({"report_incomplete": "Result bundle unavailable"}),
            Some(("test_report_incomplete", "Result bundle unavailable")),
        ),
        "test",
    );
    assert!(!missing.to_string().contains("TIMEOUT"));
}

#[test]
fn stale_history_cannot_direct_cli_or_mcp_to_another_jobs_failures() {
    for (code, warning) in [
        ("test_failed", "write_failed"),
        ("test_report_incomplete", "superseded"),
    ] {
        let doc = crate::output::json_status_document(
            json!({
                "executed":1,"failed":1,"flake_report":{"history_warning":warning,"failed_configurations":{"AppTests/testCost":["Gold"]}}
            }),
            Some((code, "test failed")),
        );
        let result =
            crate::mcp_server::tool_call_result("xcloom_test", &json!({}), Ok(doc.to_string()));
        let mcp: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(result["isError"], true);
        let error = printed_error(doc, "test");
        assert_eq!(fields(&mcp["error"]), fields(&error));
        let next = error["next_command"].as_str().unwrap();
        assert!(next.contains("--only-testing") && !next.contains("--only-failed"));
    }
}

#[test]
fn test_build_failure_preserves_selection_and_never_suggests_stale_failures() {
    // Xcode 27.2, xcresulttool get build-results reports status failed in both cases.
    for message in [
        "cannot find 'invoiceMissingValue' in scope",
        "Undefined symbol: _XCLoomMissingPrice",
    ] {
        let mut doc = crate::output::json_status_document(
            json!({"runner":"xcodebuild","executed":0,"failed":0}),
            Some(("test_failed", message)),
        );
        doc["error"]["stage"] = json!("build");
        let reply =
            crate::mcp_server::tool_call_result("xcloom_test", &json!({}), Ok(doc.to_string()));
        assert_eq!(reply["isError"], true);
        let mcp: Value =
            serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap();
        let cli = printed_error(doc, "test");
        assert_eq!(fields(&mcp["error"]), fields(&cli));
        for err in [&cli, &mcp["error"]] {
            assert_eq!(err["stage"], "build");
            assert_eq!(err["code"], "test_failed");
            assert_eq!(err["message"], message);
            let cause = err["likely_cause"].as_str().unwrap();
            assert!(
                cause.contains("build failed") && cause.contains("earlier run"),
                "{cause}"
            );
            let next = err["next_command"].as_str().unwrap();
            assert!(
                !next.contains("--only-failed") && next.contains("original test request"),
                "{next}"
            );
        }
    }
}
