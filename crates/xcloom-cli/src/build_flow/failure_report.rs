//! How a failed local build is reported, by `xcloom build` and by the commands that build before
//! doing more (`run`, `dev`): the same `build_failed` JSON document with `diagnostics`, or the
//! same text summary with the compiler errors, so a compile error gets one code and one next step
//! whichever command hit it.

use super::{format_local_build_summary, normalize_local_build_failure_json};
use crate::error_guidance::ErrorFacts;
use crate::output::CliError;
use serde_json::{json, Value};
use xcloom_core::diagnostics::{format_diagnostics_human, CompilerDiagnostic};

/// What [`print_build_report_details`] printed, for the lines that follow it.
pub(crate) struct BuildReportDetails {
    /// The remote failure card, still to be printed last.
    pub(crate) card: Option<String>,
    /// Whether the compiler diagnostics are on stderr already.
    pub(crate) printed_diagnostics: bool,
}

/// Prints to stderr what follows a build's summary line: the compiler errors of a failed build,
/// or the warnings of a successful one.
pub(crate) fn print_build_report_details(res: &Value, failed: bool) -> BuildReportDetails {
    let card = crate::remote_progress::failure_card(res, crate::term_style::TermEnv::stderr());
    let mut printed_diagnostics = res["diagnostics_printed"] == json!(true);
    if res["status"].as_str() == Some("failed") && !printed_diagnostics {
        if let Ok(diags) =
            serde_json::from_value::<Vec<CompilerDiagnostic>>(res["diagnostics"].clone())
        {
            let human = format_diagnostics_human(&diags, if card.is_some() { 3 } else { 10 });
            if !human.is_empty() {
                eprintln!("{human}");
                printed_diagnostics = true;
            }
        }
    } else if !failed
        && let Ok(diags) =
            serde_json::from_value::<Vec<CompilerDiagnostic>>(res["diagnostics"].clone())
    {
        let warns = xcloom_worker::format_compiler_warnings_human(&diags, 20);
        if !warns.is_empty() {
            eprint!("{warns}");
        }
    }
    BuildReportDetails {
        card,
        printed_diagnostics,
    }
}

/// The part of a build error to print: once the compiler output is on screen as structured
/// diagnostics, only the first line (which tool failed) instead of the whole stderr again.
pub(crate) fn shown_build_error(err: &str, printed_diagnostics: bool) -> &str {
    if printed_diagnostics {
        err.lines().next().unwrap_or(err).trim_end_matches(':')
    } else {
        err
    }
}

/// `err` from the local build pipeline as the error of a command that builds first (`run`,
/// `dev`), coded the way `xcloom build` codes it: a failure nothing more specific names is
/// `build_failed` (not `runtime_error`), keeping what the failing site knows (`likely_cause`,
/// `next_command`); typed failures keep their code (`generator_failed`, `project_not_found`).
pub(crate) fn build_failure_error(err: anyhow::Error) -> anyhow::Error {
    if crate::output::error_code(&err) != "runtime_error" {
        return err;
    }
    let facts = crate::error_guidance::error_facts(&err);
    CliError::with_facts(
        "build_failed",
        crate::output::render_error_message(&err),
        facts,
    )
}

/// Reports the failed local build `res` (a pipeline report whose `status` is not `succeeded`)
/// the way `xcloom build` does and returns the `build_failed` error the command then fails with.
/// With `json` the report is printed as the command's JSON document (`ok: false`, `error`,
/// `diagnostics`), so the error adds no second one; otherwise the summary line goes to stdout and
/// the compiler errors to stderr, and the returned message is only the line the diagnostics do
/// not already show. `rerun` is the command to run after fixing a compile error (the same `run`
/// with its flags); without it the shared guidance picks the next command.
pub(crate) fn local_build_failure(res: Value, json: bool, rerun: Option<String>) -> anyhow::Error {
    let next_command = rerun.filter(|_| has_compile_errors(&res));
    if json {
        let doc = failed_build_document(res, next_command);
        let message = doc["error"]["message"]
            .as_str()
            .unwrap_or("build failed")
            .to_string();
        match serde_json::to_string_pretty(&doc) {
            Ok(text) => crate::emit_json_line(text),
            Err(e) => return CliError::err("build_failed", format!("{message} ({e})")),
        }
        return CliError::err(
            "build_failed",
            shown_build_error(&message, true).to_string(),
        );
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    println!(
        "{}",
        format_local_build_summary(
            &res,
            crate::term_style::TermEnv::stdout(),
            home.as_deref(),
            None
        )
    );
    let details = print_build_report_details(&res, true);
    if let Some(card) = details.card {
        eprintln!("{card}");
    }
    let err = res["error"]
        .as_str()
        .or_else(|| res["error"]["message"].as_str())
        .filter(|e| !e.trim().is_empty())
        .unwrap_or("build failed");
    CliError::with_facts(
        "build_failed",
        shown_build_error(err, details.printed_diagnostics).to_string(),
        ErrorFacts {
            next_command,
            ..ErrorFacts::default()
        },
    )
}

/// Empties `diagnostics` of a failed build document whose error came before any compiler ran (the
/// project generator failed): the generator's own output is in the message, and read as compiler
/// output its `Parsing project spec failed: 7:1: error: ...` became a diagnostic whose file was
/// the message prefix.
pub(crate) fn drop_pre_build_diagnostics(doc: &mut Value, err: &anyhow::Error) {
    if xcloom_worker::ProjectGeneratorFailed::find(err).is_some()
        && let Some(obj) = doc.as_object_mut()
    {
        obj.insert("diagnostics".into(), json!([]));
    }
}

/// Whether `res` carries a compiler error in `diagnostics`.
fn has_compile_errors(res: &Value) -> bool {
    res["diagnostics"]
        .as_array()
        .is_some_and(|d| d.iter().any(|d| d["severity"].as_str() == Some("error")))
}

/// The `--json` document of the failed local build `res`, as `xcloom build --json` prints it
/// (`ok: false`, `error` with `code`, `message` and `exit_code`, `diagnostics` kept), with
/// `next_command` when the caller knows the command to rerun. The printer adds `summary` and
/// `likely_cause` (`output::finish_json_text`). Pure.
pub(crate) fn failed_build_document(mut res: Value, next_command: Option<String>) -> Value {
    normalize_local_build_failure_json(&mut res, "build_failed");
    if let (Some(next), Some(err)) = (next_command, res["error"].as_object_mut()) {
        err.insert("next_command".into(), json!(next));
    }
    res
}

#[cfg(test)]
#[path = "failure_report_tests.rs"]
mod tests;
