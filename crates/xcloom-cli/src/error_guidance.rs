//! The fields that tell an agent what to do about a failed command. Every `--json` error object
//! and every MCP error result carries them next to `code`, `message` and `exit_code`:
//!
//! - `summary`: one line saying what happened;
//! - `likely_cause`: one sentence saying why it usually happens;
//! - `next_command`: one command to run as-is, or the exact action when no command fits;
//! - `available_schemes`: the schemes to choose from, only when the scheme was unknown or could
//!   not be picked.
//!
//! [`guidance`] computes them from the error code, the message, the facts the failing site
//! attached ([`ErrorFacts`]) and the command that failed. Causes and fixed commands come from the
//! `xcloom explain` catalog, which also feeds `xcloom explain` and the text-mode `Hint:` line.
//! [`complete_error_object`] writes them into an `error` object that lacks them. The CLI calls it
//! for every JSON document it prints (`output::emit_json_line`) and the MCP server for every tool
//! result, so the CLI and MCP give the same fields for the same error.

use serde_json::{Map, Value};

/// Facts only the failing site knows, carried in the error until it is rendered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ErrorFacts {
    /// The command for this exact failure, such as the corrected command line of a usage error.
    pub(crate) next_command: Option<String>,
    /// Why this exact failure happened, when the site knows better than the catalog.
    pub(crate) likely_cause: Option<String>,
    /// The schemes the project offers, when the scheme was unknown or could not be picked.
    pub(crate) available_schemes: Vec<String>,
}

/// The fields [`complete_error_object`] adds to an error object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ErrorGuidance {
    pub(crate) summary: String,
    pub(crate) likely_cause: String,
    pub(crate) next_command: String,
    pub(crate) available_schemes: Vec<String>,
}

/// The `likely_cause` of an error that has no catalog entry.
const UNKNOWN_CAUSE: &str = "An underlying tool or step failed; the message has the exact error.";
/// The `next_command` of an error with no better suggestion: it checks Xcode, simulators,
/// signing and the project in one run.
const FALLBACK_COMMAND: &str = "xcloom doctor";
/// Commands that take `--scheme`; a scheme error elsewhere suggests `xcloom build`.
const SCHEME_COMMANDS: &[&str] = &[
    "build",
    "test",
    "run",
    "archive",
    "testflight",
    "init",
    "hot",
];
/// The commands whose `project_not_found` error comes from `require_local_project`.
const PROJECT_COMMANDS: &[&str] = &[
    "init",
    "build",
    "test",
    "run",
    "archive",
    "testflight",
    "dev",
    "lsp",
    "bench",
    "hot",
    "preview",
];
const MAX_SUMMARY_CHARS: usize = 240;

/// The guidance for an error with `code` and `message` raised by `command` (`"build"`,
/// `"sim screenshot"`; `None` when unknown). Pure: reads only its arguments and the built-in
/// explain catalog.
pub(crate) fn guidance(
    code: &str,
    message: &str,
    facts: &ErrorFacts,
    command: Option<&str>,
) -> ErrorGuidance {
    if code == "no_affected_tests" {
        return ErrorGuidance {
            summary: "No tests ran.".to_string(),
            likely_cause: first_sentence(message),
            next_command: "Check which tests the scheme or package enables, check the changed files and filters, or pass --allow-empty when an empty affected selection is expected.".to_string(),
            available_schemes: Vec::new(),
        };
    }
    if matches!(code, "build_failed" | "runtime_error")
        && message.contains("reading bundle resource '")
        && message.contains("' for target '")
        && facts.next_command.is_none()
    {
        return ErrorGuidance {
            summary: summary_line(code, message),
            likely_cause: "The target could not read a file or folder listed in Copy Bundle Resources.".into(),
            next_command: "Restore the input or follow the project's setup instructions, then repeat the same command.".into(),
            available_schemes: facts.available_schemes.clone(),
        };
    }
    if let Some(missing) = MissingArgument::parse(message) {
        return ErrorGuidance {
            summary: summary_line(code, message),
            likely_cause: missing.likely_cause(),
            next_command: missing.next_call(),
            available_schemes: facts.available_schemes.clone(),
        };
    }
    let report = xcloom_core::explain::explain_error_text(
        &format!("xcloom: error [{code}]: {message}"),
        None,
    );
    let diagnosis = report.diagnoses.first();
    let likely_cause = facts
        .likely_cause
        .clone()
        .filter(|c| !c.trim().is_empty())
        .or_else(|| diagnosis.map(|d| first_sentence(&d.root_cause)))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| UNKNOWN_CAUSE.to_string());
    let catalog_commands = diagnosis.map_or(&[][..], |d| d.suggested_commands.as_slice());
    let next_command = facts
        .next_command
        .clone()
        .filter(|c| !c.trim().is_empty())
        .or_else(|| scheme_command(&facts.available_schemes, command))
        .or_else(|| command_template(code, command))
        .or_else(|| {
            catalog_commands
                .iter()
                .find(|c| is_command(c))
                .or_else(|| catalog_commands.first())
                .cloned()
        })
        .unwrap_or_else(|| FALLBACK_COMMAND.to_string());
    ErrorGuidance {
        summary: summary_line(code, message),
        likely_cause,
        next_command: squash(&next_command),
        available_schemes: facts.available_schemes.clone(),
    }
}

/// An MCP call that left out an argument the tool (or one of its actions) needs, from the
/// handlers' `xcloom_merge requires `action`` / `xcloom_sim(lease_renew) requires `udid``
/// messages.
#[derive(Debug, PartialEq, Eq)]
struct MissingArgument {
    tool: String,
    action: Option<String>,
    arg: String,
}

impl MissingArgument {
    fn parse(message: &str) -> Option<Self> {
        let line = message.lines().next()?.trim();
        let (head, rest) = line.split_once(" requires `")?;
        let arg = rest.split_once('`')?.0;
        let (tool, action) = match head.split_once('(') {
            Some((tool, action)) => (tool, Some(action.strip_suffix(')')?)),
            None => (head, None),
        };
        let ident = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        (tool.starts_with("xcloom_") && ident(tool) && ident(arg) && action.is_none_or(ident)).then(
            || Self {
                tool: tool.to_string(),
                action: action.map(str::to_string),
                arg: arg.to_string(),
            },
        )
    }

    fn likely_cause(&self) -> String {
        match &self.action {
            Some(action) => format!(
                "The call left out `{}`, which `{}` needs for action `{action}`.",
                self.arg, self.tool
            ),
            None => format!(
                "The call left out `{}`, which `{}` needs.",
                self.arg, self.tool
            ),
        }
    }

    /// The same call with the argument filled in: `xcloom_merge {"action": "<pbxproj|...>"}`,
    /// listing the allowed values from the tool's schema, else a `<arg>` placeholder.
    fn next_call(&self) -> String {
        let schema = crate::mcp_server::mcp_tools_schema();
        let values: Vec<String> = schema
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t["name"] == self.tool.as_str())
            .and_then(|t| t["inputSchema"]["properties"][&self.arg]["enum"].as_array())
            .map(|e| {
                e.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let value = if values.is_empty() {
            format!("<{}>", self.arg)
        } else {
            format!("<{}>", values.join("|"))
        };
        let mut args = Map::new();
        if let Some(action) = &self.action {
            args.insert("action".into(), Value::from(action.clone()));
        }
        args.insert(self.arg.clone(), Value::from(value));
        format!("{} {}", self.tool, Value::Object(args))
    }
}

/// A handler's `<tool> requires `<arg>`` error (see [`MissingArgument`]) as the `usage_error` it
/// is, so a call missing an action-specific argument gets the same code and exit code as one
/// missing a schema-`required` argument. `None` when `err` is anything else or already has a
/// specific code.
pub(crate) fn missing_argument_usage_error(err: &anyhow::Error) -> Option<anyhow::Error> {
    (crate::output::error_code(err) == "runtime_error"
        && MissingArgument::parse(&err.to_string()).is_some())
    .then(|| crate::output::CliError::err("usage_error", format!("{err:#}")))
}

/// The facts the sites attached to `err`: [`crate::output::CliError`] facts, the scheme list
/// of a Direct Engine unknown-scheme error, and the edit that fixes an invalid `.xcloom.json`.
pub(crate) fn error_facts(err: &anyhow::Error) -> ErrorFacts {
    let mut facts = err
        .chain()
        .find_map(|e| e.downcast_ref::<crate::output::CliError>())
        .map(|c| c.facts.clone())
        .unwrap_or_default();
    if facts.available_schemes.is_empty()
        && let Some(direct) = xcloom_direct::DirectInvalidInputError::find(err)
    {
        facts.available_schemes = direct.available_schemes();
    }
    if facts.next_command.is_none()
        && let Some(config) = xcloom_core::config::InvalidRepoConfig::find(err)
    {
        facts.next_command = Some(config.fix());
        facts.likely_cause = Some(config.cause());
    }
    if facts.next_command.is_none()
        && let Some(generator) = xcloom_worker::ProjectGeneratorFailed::find(err)
    {
        facts.next_command = Some(generator.next_command());
        facts.likely_cause = Some(generator.likely_cause());
    }
    if facts.next_command.is_none()
        && let Some(unreachable) = xcloom_worker::RemoteCacheUnreachable::find(err)
    {
        let cmd = crate::output::cli_command()
            .filter(|c| ["build", "archive", "testflight"].contains(c))
            .unwrap_or("build");
        facts.next_command = Some(format!("xcloom {cmd}"));
        facts.likely_cause = Some(crate::sensitive_args::redact_url_userinfo(&format!(
            "Nothing usable answered at {} ({}); without --remote-cas-required the same command builds with the local cache.",
            unreachable.base_url, unreachable.reason
        )).into_owned());
    }
    if facts.next_command.is_none()
        && let Some(input) = xcloom_pack::PreflightInputError::find(err)
    {
        facts.next_command = Some("xcloom preflight <path/to/App.ipa>".to_string());
        facts.likely_cause = Some(match input {
            xcloom_pack::PreflightInputError::NotFound(_) => {
                "Nothing exists at the path given to preflight; it checks a built .ipa, .app or .xcarchive.".to_string()
            }
            xcloom_pack::PreflightInputError::Unsupported(_) => {
                "Preflight checks a built .ipa, .app or .xcarchive, and the path is none of these.".to_string()
            }
        });
    }
    facts
}

/// Store `facts` in an error object so [`complete_error_object`] reads them back after the
/// document has passed through code that only sees JSON.
pub(crate) fn insert_facts(error: &mut Map<String, Value>, facts: &ErrorFacts) {
    for (key, value) in [
        ("next_command", &facts.next_command),
        ("likely_cause", &facts.likely_cause),
    ] {
        if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
            error.insert(key.into(), Value::from(v));
        }
    }
    if !facts.available_schemes.is_empty() {
        error.insert(
            "available_schemes".into(),
            Value::from(facts.available_schemes.clone()),
        );
    }
}

/// Text fields of an error object whose URLs lose their `user:password@` part
/// ([`complete_error_object`]).
const REDACTED_ERROR_FIELDS: [&str; 4] = ["message", "detail", "next_command", "likely_cause"];

/// Add the guidance fields an error object lacks. Fields already set (by the site, or by an
/// earlier pass) are kept. Returns whether anything was added or redacted.
pub(crate) fn complete_error_object(error: &mut Map<String, Value>, command: Option<&str>) -> bool {
    fn field<'a>(error: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
        error.get(key)?.as_str().filter(|s| !s.trim().is_empty())
    }
    if field(error, "code").is_none() && field(error, "message").is_none() {
        return false;
    }
    // Fields built outside `render_error_message` (build reports, MCP results, a site's own
    // `next_command`) lose URL credentials here, before they are printed, summarized or used to
    // derive guidance.
    let mut redacted = false;
    for key in REDACTED_ERROR_FIELDS {
        if let Some(Value::String(text)) = error.get_mut(key)
            && let std::borrow::Cow::Owned(clean) = crate::sensitive_args::redact_url_userinfo(text)
        {
            *text = clean;
            redacted = true;
        }
    }
    if ["summary", "likely_cause", "next_command"]
        .iter()
        .all(|k| field(error, k).is_some())
    {
        return redacted;
    }
    let text = |key: &str| field(error, key);
    let code = text("code").unwrap_or("runtime_error");
    let message = text("message").or_else(|| text("detail")).unwrap_or(code);
    let facts = ErrorFacts {
        next_command: text("next_command").map(str::to_owned),
        likely_cause: text("likely_cause").map(str::to_owned),
        available_schemes: error
            .get("available_schemes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    };
    let g = guidance(code, message, &facts, command);
    for (key, value) in [
        ("summary", g.summary),
        ("likely_cause", g.likely_cause),
        ("next_command", g.next_command),
    ] {
        if field(error, key).is_none() {
            error.insert(key.into(), Value::from(value));
        }
    }
    if !g.available_schemes.is_empty() {
        error.insert("available_schemes".into(), Value::from(g.available_schemes));
    }
    true
}

/// Complete the `error` object of a failed document (`ok: false`). Returns whether it changed.
/// Use the report's results before falling back to generic advice for an error code.
pub(crate) fn complete_document_error(doc: &mut Value, command: Option<&str>) -> bool {
    if doc.get("ok") != Some(&Value::Bool(false)) {
        return false;
    }
    let report = report_error_guidance(doc, command);
    doc.get_mut("error")
        .and_then(Value::as_object_mut)
        .is_some_and(|e| {
            let mut changed = false;
            if let Some((cause, next)) = report {
                for (key, value) in [("likely_cause", cause), ("next_command", next)] {
                    if e.get(key).and_then(Value::as_str).is_none_or(str::is_empty) {
                        e.insert(key.into(), Value::from(value));
                        changed = true;
                    }
                }
            }
            complete_error_object(e, command) || changed
        })
}

/// Commands that rebuild after a compile error is fixed; any other command suggests `xcloom
/// build`.
const REBUILD_COMMANDS: &[&str] = &["build", "run", "test", "archive"];

fn report_error_guidance(doc: &Value, command: Option<&str>) -> Option<(String, String)> {
    match doc["error"]["code"].as_str()? {
        "test_failed" | "test_report_incomplete"
            if doc["flake_report"]["history_warning"].is_string() =>
        {
            return Some((
                "The shared retry history does not represent this test run.".into(),
                "Fix the reported problem, then use --only-testing with the exact test IDs from this report.".into(),
            ));
        }
        "test_report_incomplete" if doc["flake_report"]["failed_configurations"].is_object() => {
            return Some((
                "The run did not confirm every previously failing test configuration.".into(),
                "Restore the original test plan settings and repeat the failed selection. For intentional changes, run the full selection without --only-failed.".into(),
            ));
        }
        "test_failed" if doc["executed"] == 0 && doc["suggested_test_id"].is_string() => {
            return Some((
                "Xcode lists a different spelling of the requested test.".into(),
                "Copy suggested_test_id, including its backticks, into --only-testing or the MCP only_testing array.".into(),
            ));
        }
        // A build or launch failure leaves the last recorded test outcomes intact.
        "test_failed" if doc["failed"] == 0 || doc["executed"] == 0 => {
            let cause = if doc["error"]["stage"] == "build" {
                "The test build failed before any test ran. Failure history may refer to an earlier run."
            } else if doc["executed"] == 0 {
                "No test results were reported. Failure history may refer to an earlier run."
            } else {
                "The test command failed without reporting a failed test."
            };
            return Some((cause.into(), "Fix the reported error, then repeat the original test request with the same options.".into()));
        }
        "build_failed" => {}
        _ => return None,
    }
    // Ignore driver summaries without a file so each compiler error counts once.
    let mut errors = doc["diagnostics"]
        .as_array()?
        .iter()
        .filter(|d| d["severity"].as_str() == Some("error") && d["file"].is_string());
    let first = errors.next()?;
    let file = first["file"].as_str()?;
    let at = match (first["line"].as_u64(), first["column"].as_u64()) {
        (Some(line), Some(col)) => format!("{file}:{line}:{col}"),
        (Some(line), None) => format!("{file}:{line}"),
        _ => file.to_string(),
    };
    let n = 1 + errors.count();
    let plural = if n == 1 { "" } else { "s" };
    let cmd = command
        .filter(|c| REBUILD_COMMANDS.contains(c))
        .unwrap_or("build");
    Some((
        format!("{n} compile error{plural}; first at {at}"),
        format!("xcloom {cmd}"),
    ))
}

/// The xcloom command an MCP tool runs, for suggestions: `xcloom_build` is `build`,
/// `xcloom_diff_ui` is `diff-ui`.
pub(crate) fn mcp_tool_command(tool: &str) -> String {
    tool.strip_prefix("xcloom_")
        .unwrap_or(tool)
        .replace('_', "-")
}

/// One line saying what happened: the first line of `message` without a leading `<code>: `,
/// joined with the next line when it only introduces it (`xcodebuild failed:`), and clipped.
pub(crate) fn summary_line(code: &str, message: &str) -> String {
    let mut lines = message.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return format!("{code}: the command failed");
    };
    let first = first
        .strip_prefix(code)
        .and_then(|rest| rest.strip_prefix(": "))
        .unwrap_or(first);
    let line = match lines.next() {
        Some(next) if first.ends_with(':') => format!("{first} {next}"),
        _ => first.to_string(),
    };
    clip_at_clause(&line, MAX_SUMMARY_CHARS)
}

/// `s` cut to at most `max_chars`: at the end of its first clause (`; ` or `. `) when that
/// clause fits, else at the last word boundary that fits, followed by `...`. A summary never
/// ends in the middle of a word.
fn clip_at_clause(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let limit = s.char_indices().nth(max_chars).map_or(s.len(), |(i, _)| i);
    let head = &s[..limit];
    let clause_end = head.char_indices().find(|&(i, c)| {
        (c == ';' || c == '.')
            && i > 0
            && head[i + 1..].starts_with(' ')
            && !head[..i].ends_with("e.g")
            && !head[..i].ends_with("i.e")
    });
    if let Some((end, _)) = clause_end {
        return s[..end].to_string();
    }
    match head.rfind(' ') {
        Some(space) if space > 0 => format!("{}...", head[..space].trim_end()),
        _ => clip(s, max_chars),
    }
}

/// `xcloom <command> --scheme <first>` when the site listed schemes.
fn scheme_command(schemes: &[String], command: Option<&str>) -> Option<String> {
    let first = schemes.first()?;
    let cmd = command
        .filter(|c| SCHEME_COMMANDS.contains(c))
        .unwrap_or("build");
    Some(format!("xcloom {cmd} --scheme {}", quote(first)))
}

/// Suggestions that depend on which command failed.
fn command_template(code: &str, command: Option<&str>) -> Option<String> {
    let cmd = command.map(|c| c.replace('.', " "))?;
    match code {
        "usage_error" => Some(format!("xcloom {cmd} --help")),
        "project_not_found" if PROJECT_COMMANDS.contains(&cmd.as_str()) => {
            Some(format!("xcloom {cmd} --repo <path/to/App>"))
        }
        // From `project_detect::resolve_repo_dir`, which every command with `--repo` calls.
        "repo_not_found" | "invalid_repo" => Some(format!("xcloom {cmd} --repo <path/to/App>")),
        _ => None,
    }
}

/// Whether a catalog step can be run as-is: it starts with the program name in lower case
/// (`xcloom ...`, `xcrun ...`), splits into shell words, and has no parentheses outside quotes
/// (a prose note such as `(overwrite it)` would be a shell syntax error). Steps that describe an
/// action start with a capital letter.
fn is_command(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && shlex::split(s).is_some_and(|words| !words.is_empty())
        && !has_unquoted_paren(s)
}

/// Whether `s` has `(` or `)` outside single or double quotes.
fn has_unquoted_paren(s: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for ch in s.chars() {
        match (quote, ch) {
            _ if escaped => escaped = false,
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('"') | None, '\\') => escaped = true,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (None, '(' | ')') => return true,
            (None, _) => {}
        }
    }
    false
}

/// The first sentence of `text`, ignoring full stops inside backticks and after `e.g`/`i.e`.
fn first_sentence(text: &str) -> String {
    let text = squash(text);
    let mut in_code = false;
    for (i, ch) in text.char_indices() {
        match ch {
            '`' => in_code = !in_code,
            '.' if !in_code => {
                let head = &text[..i];
                let next_is_sentence = text[i + 1..]
                    .strip_prefix(' ')
                    .and_then(|rest| rest.chars().next())
                    .is_some_and(char::is_uppercase);
                if next_is_sentence && !head.ends_with("e.g") && !head.ends_with("i.e") {
                    return text[..=i].to_string();
                }
            }
            _ => {}
        }
    }
    text
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}...", &s[..idx]),
        None => s.to_string(),
    }
}

pub(crate) fn quote(s: &str) -> String {
    shlex::try_quote(s).map_or_else(|_| s.to_string(), |q| q.into_owned())
}

#[cfg(test)]
#[path = "error_guidance_tests.rs"]
mod tests;
