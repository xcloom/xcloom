//! Human output of `xcloom init`, as a pure function over the report `--json` prints.
//!
//! One header line names the project and scheme, then one aligned line per setup step with a
//! status mark, then the restart note and the next steps. Paths inside the repository are shown
//! relative to it and paths in the home directory start with `~`.

use crate::term_style::{paint, tilde_path};
use serde_json::Value;
use std::path::Path;

const LABEL_WIDTH: usize = 14;

/// Inputs of the human report besides the JSON report.
pub(crate) struct InitRenderContext<'a> {
    /// The canonical repository directory the report's paths were built from.
    pub(crate) repo: &'a Path,
    pub(crate) home: Option<&'a Path>,
    pub(crate) color: bool,
    /// Next-step commands with a short reason each (the report keeps only the commands).
    pub(crate) next_steps: &'a [(String, &'a str)],
    /// Steps for other editors on this machine, listed apart from the next steps.
    pub(crate) optional_steps: &'a [(String, &'a str)],
}

/// `head` and `body` go to stdout, `warnings` to stderr between them.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InitHumanOutput {
    pub(crate) head: String,
    pub(crate) warnings: Vec<String>,
    pub(crate) body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Done,
    /// `--dry-run`: the step would run.
    Planned,
    Warn,
    Fail,
    Skipped,
}

impl Mark {
    fn painted(self, color: bool) -> String {
        let (glyph, sgr) = match self {
            Mark::Done => ("✓", "32"),
            Mark::Planned => ("•", "36"),
            Mark::Warn => ("!", "33"),
            Mark::Fail => ("✗", "31"),
            Mark::Skipped => ("-", "2"),
        };
        paint(glyph, sgr, color)
    }
}

/// `path` relative to the repository when inside it, else with `~` for the home directory.
pub(crate) fn display_path(path: &str, repo: &Path, home: Option<&Path>) -> String {
    match Path::new(path).strip_prefix(repo) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel.display().to_string(),
        _ => tilde_path(path, home),
    }
}

fn scheme_source_text(source: &str) -> &'static str {
    match source {
        "flag" => "from --scheme",
        "existing_config" => "from .xcloom.json",
        "shared_scheme_file" => "from the project's shared scheme",
        "pbxproj_app_target" => "from the project's application targets",
        "xcodebuild_list" => "from `xcodebuild -list`",
        "xcodegen_app_target" => "from project.yml's application targets",
        _ => "from the package's executable product",
    }
}

/// `project App.xcodeproj`, `XcodeGen project.yml`, ... from the report.
fn container_text(report: &Value) -> String {
    use crate::project_detect::{describe_project, ContainerKind, ProjectKind};
    let kind = ProjectKind::parse(str_at(report, "project_kind"));
    let container = match (str_at(report, "workspace"), str_at(report, "project")) {
        (w, _) if !w.is_empty() => Some((&ContainerKind::Workspace, w)),
        (_, p) if !p.is_empty() => Some((&ContainerKind::Project, p)),
        _ => None,
    };
    // Reports without `project_kind` (none today) still read as before.
    let kind = kind.or(container.is_none().then_some(ProjectKind::SwiftPackage));
    describe_project(kind, container)
}

/// Columns of `steps` commands, each with its reason as a comment.
fn steps_text(steps: &[(String, &str)]) -> String {
    let width = steps.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    steps
        .iter()
        .map(|(cmd, why)| format!("  {cmd:<width$}  # {why}\n"))
        .collect()
}

struct Rows {
    lines: Vec<String>,
    color: bool,
}

impl Rows {
    fn push(&mut self, mark: Mark, label: &str, text: &str) {
        self.lines.push(format!(
            "  {} {label:<LABEL_WIDTH$}{text}",
            mark.painted(self.color)
        ));
    }

    /// A line under the previous row, aligned with its text.
    fn push_continuation(&mut self, text: &str) {
        self.lines
            .push(format!("{}{text}", " ".repeat(4 + LABEL_WIDTH)));
    }
}

fn str_at<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

pub(crate) fn render_init_human(report: &Value, ctx: &InitRenderContext) -> InitHumanOutput {
    let dry = report["dry_run"].as_bool() == Some(true);
    let path = |p: &str| display_path(p, ctx.repo, ctx.home);
    let done = if dry { Mark::Planned } else { Mark::Done };
    // "wrote" / "would write" and friends.
    let verb = |past: &str, would: &str| -> String {
        if dry {
            would.to_string()
        } else {
            past.to_string()
        }
    };

    let container = container_text(report);
    let generator = str_at(report, "project_generator");
    let guessed = if report["scheme_guessed"].as_bool() == Some(true) {
        " (auto-selected; verify in .xcloom.json)"
    } else {
        ""
    };
    let lead = if dry {
        "Dry run, nothing written:"
    } else {
        "Set up XCLoom for"
    };
    let scheme = match str_at(report, "scheme") {
        "" => format!("scheme detected after `{generator}` runs"),
        s => format!(
            "scheme `{s}` {}{guessed}",
            scheme_source_text(str_at(report, "scheme_source"))
        ),
    };
    let head = format!("{lead} {container}, {scheme}\n");

    let mut rows = Rows {
        lines: Vec::new(),
        color: ctx.color,
    };
    match str_at(report, "generator_status") {
        "planned" => rows.push(done, "generator", &format!("would run {generator}")),
        "ran" => rows.push(done, "generator", &format!("ran {generator}")),
        "skipped" => rows.push(
            Mark::Skipped,
            "generator",
            &format!("skipped {generator} (--no-generate)"),
        ),
        _ => {}
    }
    let config = path(str_at(report, "config_path"));
    match str_at(report, "config_status") {
        "kept" => rows.push(
            done,
            "config",
            &format!(
                "{} {config} unchanged (--force regenerates it)",
                verb("kept", "would keep")
            ),
        ),
        _ => rows.push(
            done,
            "config",
            &format!("{} {config}", verb("wrote", "would write")),
        ),
    }

    let gha = &report["github_actions"];
    if matches!(str_at(gha, "status"), "installed" | "planned") {
        rows.push(
            done,
            "workflow",
            &format!(
                "{} {}",
                verb("wrote", "would write"),
                path(str_at(gha, "path"))
            ),
        );
    }
    let lsp = &report["lsp"];
    if matches!(str_at(lsp, "status"), "installed" | "planned") {
        let paths: Vec<String> = lsp["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(path)
            .collect();
        rows.push(
            done,
            "LSP",
            &format!("{} {}", verb("wrote", "would write"), paths.join(", ")),
        );
    }

    let mcp = &report["mcp"];
    if str_at(mcp, "status") == "skipped" {
        rows.push(Mark::Skipped, "MCP server", &skipped_text(mcp));
    } else {
        let mut parts: Vec<String> = Vec::new();
        for c in mcp["clients"].as_array().into_iter().flatten() {
            if matches!(str_at(c, "status"), "requires_global" | "skipped" | "error") {
                continue;
            }
            let client = str_at(c, "client");
            parts.push(format!("{client} ({})", path(str_at(c, "path"))));
        }
        if !parts.is_empty() {
            rows.push(
                done,
                "MCP server",
                &format!(
                    "{} {}",
                    verb("registered for", "would register for"),
                    parts.join(", ")
                ),
            );
        }
    }

    let skills = &report["skills"];
    if str_at(skills, "status") == "skipped" {
        rows.push(Mark::Skipped, "agent skills", &skipped_text(skills));
    } else {
        let dirs: Vec<String> = skills["dirs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(path)
            .collect();
        if !dirs.is_empty() {
            rows.push(
                done,
                "agent skills",
                &format!(
                    "{} {}",
                    verb("installed in", "would install in"),
                    dirs.join(", ")
                ),
            );
        }
    }

    let hook = &report["claude_hook"];
    match str_at(hook, "status") {
        "skipped" => rows.push(Mark::Skipped, "Claude hook", &skipped_text(hook)),
        "unchanged" => rows.push(
            done,
            "Claude hook",
            &format!("already in {}", path(str_at(hook, "path"))),
        ),
        _ => rows.push(
            done,
            "Claude hook",
            &format!(
                "{} {} (hot reload after edits)",
                verb("added to", "would add to"),
                path(str_at(hook, "path"))
            ),
        ),
    }

    let merge = &report["merge_drivers"];
    if str_at(merge, "status") == "skipped" {
        rows.push(Mark::Skipped, "merge drivers", &skipped_text(merge));
    } else {
        rows.push(
            done,
            "merge drivers",
            &format!(
                "{} .pbxproj and .xcstrings in .git (not committed)",
                verb("set up for", "would set up for")
            ),
        );
    }

    let ignore = &report["gitignore"];
    match str_at(ignore, "status") {
        "skipped" => rows.push(Mark::Skipped, ".gitignore", &skipped_text(ignore)),
        "unchanged" => rows.push(done, ".gitignore", "already lists XCLoom's local files"),
        _ => {
            let added: Vec<&str> = ignore["added"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            rows.push(
                done,
                ".gitignore",
                &format!("{} {}", verb("added", "would add"), added.join(", ")),
            );
        }
    }

    let doctor = &report["doctor"];
    if doctor.is_object() {
        let mark = match str_at(doctor, "status") {
            "fail" => Mark::Fail,
            "warn" => Mark::Warn,
            _ => Mark::Done,
        };
        rows.push(mark, "doctor", str_at(doctor, "summary"));
        for f in doctor["failures"].as_array().into_iter().flatten() {
            if let Some(msg) = f["message"].as_str() {
                rows.push_continuation(msg);
            }
        }
    }

    let mut body = rows.lines.join("\n");
    body.push('\n');
    let actions: Vec<&str> = report["user_actions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !actions.is_empty() && !dry {
        body.push_str("\nYour turn:\n");
        for a in actions {
            body.push_str(&format!("  {a}.\n"));
        }
    }
    if !ctx.next_steps.is_empty() {
        body.push_str("\nNext steps:\n");
        body.push_str(&steps_text(ctx.next_steps));
    }
    if !ctx.optional_steps.is_empty() {
        body.push_str("\nOptional, for other editors on this machine:\n");
        body.push_str(&steps_text(ctx.optional_steps));
    }

    let warnings = report["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    InitHumanOutput {
        head,
        warnings,
        body,
    }
}

/// `skipped (<reason>)` for a step the report marks skipped.
fn skipped_text(step: &Value) -> String {
    match step["reason"].as_str().filter(|r| !r.is_empty()) {
        Some(r) => format!("skipped ({r})"),
        None => "skipped".to_string(),
    }
}

#[cfg(test)]
#[path = "init_render_tests.rs"]
mod tests;
