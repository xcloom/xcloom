//! Grouped top-level `xcloom --help`.
//!
//! clap lists subcommands in one flat block, so the root help template is built here. `--help`
//! shows the [`CORE_GROUPS`] commands and three starting commands; `xcloom help --all` shows every
//! command under its [`HELP_GROUPS`] heading, plus the [`LOW_LEVEL`] commands and the older
//! [`CACHE_ALIASES`], which are hidden from `--help` but stay callable.
//!
//! Hiding is applied here rather than with `#[command(hide = true)]`: every attribute on a
//! `Commands` variant adds to the one stack frame clap derive builds the whole CLI in, and debug
//! test threads have 2 MiB.

use clap::builder::styling::{AnsiColor, Styles};
use clap::builder::StyledStr;
use clap::{ArgMatches, Command, CommandFactory, FromArgMatches};

/// Help and usage-error colors. clap writes them only to a terminal and drops them under
/// `NO_COLOR`.
const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().bold())
    .usage(AnsiColor::Green.on_default().bold())
    .literal(AnsiColor::Cyan.on_default().bold())
    .error(AnsiColor::Red.on_default().bold())
    .valid(AnsiColor::Cyan.on_default().bold())
    .invalid(AnsiColor::Yellow.on_default().bold());

/// Help width when stdout is not a terminal and `COLUMNS` is not set.
pub(crate) const PIPE_HELP_WIDTH: usize = 100;

/// Help never wraps narrower than this.
const MIN_HELP_WIDTH: usize = 40;

/// Columns help wraps at: the terminal's width (`COLUMNS`, else the terminal on stdout), or
/// [`PIPE_HELP_WIDTH`] in a pipe.
pub(crate) fn help_width() -> usize {
    crate::term_style::stdout_columns()
        .unwrap_or(PIPE_HELP_WIDTH)
        .max(MIN_HELP_WIDTH)
}

/// The commands `xcloom --help` lists. Every other command is in `xcloom help --all`.
pub(crate) const CORE_GROUPS: &[(&str, &[&str])] = &[
    ("Set up", &["doctor", "init"]),
    (
        "Build & run",
        &["build", "run", "dev", "hot", "test", "clean", "cache"],
    ),
    ("Simulators & devices", &["sim", "device", "preview"]),
    ("Release", &["archive", "testflight", "preflight"]),
    ("Agents & cloud", &["mcp", "explain", "login"]),
];

/// The last lines of `xcloom --help`.
const START_HERE: &[(&str, &str)] = &[
    (
        "xcloom doctor",
        "check Xcode, simulators and signing on this Mac",
    ),
    (
        "xcloom init",
        "set up this repository and your coding agent",
    ),
    ("xcloom build", "build the app"),
];

/// Headings and the commands under each. Commands absent from this build (feature-gated) are
/// skipped; a test checks every visible command appears exactly once.
pub(crate) const HELP_GROUPS: &[(&str, &[&str])] = &[
    (
        "Build & run",
        &[
            "init", "build", "run", "dev", "hot", "test", "clean", "cache", "doctor",
        ],
    ),
    (
        "Cloud & CI",
        &[
            "login", "logout", "whoami", "context", "builds", "usage", "tokens", "ci", "status",
            "slots", "server", "worker",
        ],
    ),
    (
        "Testing & analysis",
        &[
            "matrix",
            "diff-ui",
            "xray",
            "preflight",
            "explain",
            "trace",
            "feel",
            "e2e",
            "ux",
            "bisect",
            "bench",
        ],
    ),
    (
        "Device & preview",
        &[
            "preview",
            "ota",
            "tunnel",
            "sim",
            "macos-ui",
            "device",
            "logs",
            "crash",
            "symbolicate",
        ],
    ),
    (
        "Signing & release",
        &[
            "archive",
            "testflight",
            "provision",
            "sign",
            "pack-ipa",
            "upload-asc",
            "sdk",
            "linux-build",
        ],
    ),
    (
        "Editor & agent tools",
        &[
            "mcp",
            "lsp",
            "skill",
            "merge",
            "toolchain",
            "disk",
            "telemetry",
            "completions",
        ],
    ),
];

/// Low-level commands left out of `xcloom --help` (still callable, listed by `help --all`).
/// `car` stays here: `build` and `dev` compile asset catalogs through the same code, so it is a
/// building block for scripts and Linux toolchains rather than a daily command. `verify` compares
/// two archives or runs a repository's reliability checklist, both CI steps; it made room for
/// `tunnel` on the main page, which keeps the root list at 57 commands.
pub(crate) const LOW_LEVEL: &[&str] = &[
    "verify",
    "xcodebuild",
    "bsp",
    "canvas",
    "record",
    "bundle-spm",
    "car",
    "order-profile",
    "stamp-archive",
    "repro",
    "branch",
    "sandbox",
    "frameworks",
];

/// Top-level cache commands from before `xcloom cache`, each with the `cache` subcommands that run
/// the same code. They stay callable for existing scripts, are hidden from `--help`, and `help
/// --all` lists them under [`CACHE_ALIASES_HEADING`].
pub(crate) const CACHE_ALIASES: &[(&str, &str)] = &[
    ("cache-why", "`xcloom cache why`"),
    ("cas-gc", "`xcloom cache gc`"),
    (
        "cas",
        "`xcloom cache sync` (for `sync-direct`) and `xcloom cache serve`",
    ),
    ("cas-serve", "`xcloom cache serve-plugin`"),
];

/// Heading for [`CACHE_ALIASES`] in `xcloom help --all`.
const CACHE_ALIASES_HEADING: &str = "Older cache commands (use `xcloom cache`)";

/// Headings for the `xcloom sim --help` command list (clap lists subcommands in one block).
pub(crate) const SIM_HELP_GROUPS: &[(&str, &[&str])] = &[
    (
        "Simulators",
        &[
            "list", "boot", "shutdown", "status", "lease", "daemon", "profiles", "explain",
        ],
    ),
    (
        "Apps",
        &[
            "install",
            "launch",
            "launch-instrumented",
            "logs",
            "crashes",
        ],
    ),
    (
        "Inspect & interact",
        &[
            "tree", "snapshot", "assert", "wait-for", "tap", "type", "swipe", "drag", "key",
            "button", "flow", "macos",
        ],
    ),
    ("Screenshots", &["screenshot", "capture", "diff"]),
    (
        "Device settings",
        &[
            "ui",
            "locale",
            "location",
            "privacy",
            "push",
            "open-url",
            "rotate",
            "calibrate",
            "displays",
            "fold",
            "unfold",
            "hinge",
        ],
    ),
];

/// `help_heading` of each `build`, `archive` and `testflight` flag, in display order. Flags a
/// command does not have are skipped; `--json` and `--help` stay under "Options".
pub(crate) const BUILD_HELP_HEADINGS: &[(&str, &[&str])] = &[
    (
        "Project",
        &[
            "repo",
            "scheme",
            "platform",
            "configuration",
            "xcode",
            "git_ref",
            "workspace_root",
            "fallback_config",
            "locked_packages",
            "dirty",
            "require_clean",
            "untrusted_pr",
        ],
    ),
    (
        "Signing",
        &[
            "team_id",
            "p12",
            "p12_password_env",
            "cert",
            "key",
            "chain",
            "profile",
            "extension_profile",
            "adhoc_inspect",
            "build_number",
            "allow_asc_writes",
            "xcode_archive",
            "xcode_export",
            "no_upload_symbols",
        ],
    ),
    (
        "Output",
        &[
            "out",
            "archive_out",
            "overwrite",
            "products_dir",
            "download_app",
            "dry_run",
            "scan_only",
        ],
    ),
    (
        "Remote builds",
        &[
            "local",
            "remote",
            "no_wait",
            "slot",
            "context",
            "url",
            "token",
            "ssh",
            "trigger",
            "cancel_group",
            "fresh_vm",
        ],
    ),
    (
        "Cache & engine",
        &[
            "engine",
            "explain_cache",
            "no_warm_slots",
            "cloned_source_packages_dir",
            "remote_cas",
            "remote_cas_read_only",
            "remote_cas_required",
            "remote_cas_token",
        ],
    ),
    (
        "TestFlight",
        &[
            "wait",
            "changelog",
            "groups",
            "skip_preflight",
            "uses_non_exempt_encryption",
            "submit_beta_review",
            "auto_bump_closed_train",
        ],
    ),
];

/// Commands whose flags get [`BUILD_HELP_HEADINGS`].
const BUILD_LIKE: &[&str] = &["build", "archive", "testflight"];

/// Heading for hidden low-level commands in `xcloom help --all`.
const LOW_LEVEL_HEADING: &str = "Low-level commands";

/// `sim` subcommands that stay callable but are left out of `xcloom sim --help`: the background
/// reaper the simulator lease starts itself.
const SIM_HIDDEN: &[&str] = &["reap-daemon"];

/// Internal helpers that never appear in help, not even with `--all`, and `version`, which only
/// repeats `--version`.
pub(crate) fn is_internal(name: &str) -> bool {
    name.starts_with("__") || name == "help" || name == "version"
}

fn heading(text: &str) -> String {
    let style = STYLES.get_header();
    format!("{}{text}:{}", style.render(), style.render_reset())
}

/// Greedy word wrap of `text`, which starts at column `start`, to `width` columns;
/// continuation lines are indented to `start`. Help text is ASCII, so bytes are columns.
fn wrap(text: &str, start: usize, width: usize) -> String {
    let mut out = String::new();
    let mut col = start;
    for word in text.split_whitespace() {
        if col > start {
            if col + 1 + word.len() > width {
                out.push('\n');
                out.push_str(&" ".repeat(start));
                col = start;
            } else {
                out.push(' ');
                col += 1;
            }
        }
        out.push_str(word);
        col += word.len();
    }
    out
}

fn command_lines(cmd: &Command, names: &[&str], width: usize, columns: usize) -> Vec<String> {
    let literal = STYLES.get_literal();
    names
        .iter()
        .filter_map(|n| cmd.find_subcommand(n))
        .map(|sub| {
            let name = sub.get_name();
            let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
            let pad = " ".repeat(width.saturating_sub(name.len()));
            format!(
                "  {}{name}{}{pad}  {}",
                literal.render(),
                literal.render_reset(),
                wrap(&about, 2 + width + 2, columns)
            )
        })
        .collect()
}

/// The command list of `cmd` under `groups` headings (plus `extra` when given), wrapped at
/// `columns`.
fn groups_text(
    cmd: &Command,
    groups: &[(&str, &[&str])],
    extra: &[(&str, &[&str])],
    columns: usize,
) -> String {
    let width = groups
        .iter()
        .chain(extra.iter())
        .flat_map(|(_, names)| names.iter())
        .filter(|n| cmd.find_subcommand(n).is_some())
        .map(|n| n.len())
        .max()
        .unwrap_or(0);
    groups
        .iter()
        .chain(extra.iter())
        .filter_map(|(title, names)| {
            let lines = command_lines(cmd, names, width, columns);
            (!lines.is_empty()).then(|| format!("{}\n{}", heading(title), lines.join("\n")))
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// The command list for the root help: the core commands, or with `all` every command plus the
/// low-level and older cache groups.
pub(crate) fn grouped_commands_text(cmd: &Command, all: bool, columns: usize) -> String {
    if !all {
        return groups_text(cmd, CORE_GROUPS, &[], columns);
    }
    let aliases: Vec<&str> = CACHE_ALIASES.iter().map(|(old, _)| *old).collect();
    let extra: &[(&str, &[&str])] = &[
        (LOW_LEVEL_HEADING, LOW_LEVEL),
        (CACHE_ALIASES_HEADING, &aliases),
    ];
    groups_text(cmd, HELP_GROUPS, extra, columns)
}

fn start_here_text(columns: usize) -> String {
    let literal = STYLES.get_literal();
    let width = START_HERE.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    let lines: Vec<String> = START_HERE
        .iter()
        .map(|(cmd, what)| {
            let pad = " ".repeat(width - cmd.len());
            format!(
                "  {}{cmd}{}{pad}  {}",
                literal.render(),
                literal.render_reset(),
                wrap(what, 2 + width + 2, columns)
            )
        })
        .collect();
    format!("{}\n{}", heading("Start here"), lines.join("\n"))
}

fn template(cmd: &Command, all: bool, columns: usize) -> StyledStr {
    let more = if all {
        String::new()
    } else {
        let text =
            "Run `xcloom help --all` to list every command; `xcloom <command> --help` for details.";
        format!("\n{}\n", wrap(text, 0, columns))
    };
    StyledStr::from(format!(
        "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{}\n{more}\n{}\n{{options}}{{after-help}}\n\n{}\n",
        grouped_commands_text(cmd, all, columns),
        heading("Options"),
        start_here_text(columns),
    ))
}

/// `xcloom sim --help`: the subcommands under [`SIM_HELP_GROUPS`] headings.
fn sim_template(sim: &Command, columns: usize) -> StyledStr {
    StyledStr::from(format!(
        "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{}\n\n{}\n{{options}}{{after-help}}",
        groups_text(sim, SIM_HELP_GROUPS, &[], columns),
        heading("Options"),
    ))
}

/// Puts each flag of a `build`-like command under its [`BUILD_HELP_HEADINGS`] heading.
fn with_build_headings(mut sub: Command) -> Command {
    let mut order = 0;
    for (title, ids) in BUILD_HELP_HEADINGS {
        for id in *ids {
            if sub.get_arguments().any(|a| a.get_id() == id) {
                order += 1;
                sub = sub.mut_arg(*id, |a| a.help_heading(*title).display_order(order));
            }
        }
    }
    sub
}

/// The root command with the grouped help template, low-level commands hidden, grouped `sim`
/// and `build` help, colors and the help width ([`help_width`]). Applied here rather than with
/// derive attributes: every attribute adds to the one stack frame clap derive builds the CLI in.
pub(crate) fn grouped_command(all: bool) -> Command {
    grouped_command_at(all, help_width())
}

/// [`grouped_command`] wrapped at `columns`.
pub(crate) fn grouped_command_at(all: bool, columns: usize) -> Command {
    let mut cmd = crate::Cli::command().styles(STYLES).term_width(columns);
    for name in LOW_LEVEL.iter().chain(["version"].iter()) {
        cmd = cmd.mut_subcommand(*name, |s| s.hide(true));
    }
    for (old, new) in CACHE_ALIASES {
        cmd = cmd.mut_subcommand(*old, |s| {
            let about = format!("Same as {new} (older name, kept for scripts)");
            s.hide(true).about(about)
        });
    }
    for name in BUILD_LIKE {
        cmd = cmd.mut_subcommand(*name, with_build_headings);
    }
    cmd = cmd.mut_subcommand("sim", |mut s| {
        for name in SIM_HIDDEN {
            s = s.mut_subcommand(*name, |r| r.hide(true));
        }
        let tpl = sim_template(&s, columns);
        s.help_template(tpl)
    });
    let tpl = template(&cmd, all, columns);
    cmd.help_template(tpl)
}

/// `xcloom help --all` (or `--help --all`): the grouped help including low-level commands.
pub(crate) fn wants_help_all(argv: &[std::ffi::OsString]) -> bool {
    let rest: Vec<&str> = argv.iter().skip(1).filter_map(|a| a.to_str()).collect();
    matches!(
        rest.as_slice(),
        ["help", "--all"] | ["--help", "--all"] | ["-h", "--all"]
    )
}

/// Parse argv against the grouped root command.
pub(crate) fn parse_cli(argv: &[std::ffi::OsString]) -> Result<crate::Cli, clap::Error> {
    let mut matches: ArgMatches = grouped_command(false).try_get_matches_from(argv)?;
    crate::Cli::from_arg_matches_mut(&mut matches)
}

/// The command tree `xcloom completions` describes: what `xcloom help --all` lists (low-level
/// included), without `__*` internals, hidden subcommands or hidden flags. `clap_complete`'s
/// shell generators list hidden items, and clap cannot remove a subcommand or argument, so the
/// tree is rebuilt with only the visible parts.
pub(crate) fn completion_command() -> Command {
    visible_tree(&crate::Cli::command()).version(crate::LONG_VERSION)
}

fn visible_tree(cmd: &Command) -> Command {
    let mut out = Command::new(cmd.get_name().to_string()).visible_aliases(
        cmd.get_visible_aliases()
            .map(str::to_string)
            .collect::<Vec<_>>(),
    );
    if let Some(about) = cmd.get_about() {
        out = out.about(about.clone());
    }
    let kept: Vec<&clap::Arg> = cmd.get_arguments().filter(|a| !a.is_hide_set()).collect();
    for group in cmd.get_groups() {
        let ids: Vec<clap::Id> = group
            .get_args()
            .filter(|id| kept.iter().any(|a| a.get_id() == *id))
            .cloned()
            .collect();
        if !ids.is_empty() {
            out = out.group(
                clap::ArgGroup::new(group.get_id().clone())
                    .args(ids)
                    .multiple(group.clone().is_multiple()),
            );
        }
    }
    out = out.args(kept.into_iter().cloned());
    for sub in cmd.get_subcommands() {
        if !sub.is_hide_set() && !is_internal(sub.get_name()) {
            out = out.subcommand(visible_tree(sub));
        }
    }
    out
}

/// Print the `help --all` page.
pub(crate) fn print_help_all() -> std::io::Result<()> {
    grouped_command(true).print_help()
}

#[cfg(test)]
#[path = "help_groups_tests.rs"]
mod tests;
