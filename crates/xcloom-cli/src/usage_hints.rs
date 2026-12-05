//! Usage errors that clap cannot explain well: xcodebuild-style flags (`-scheme App`,
//! `--project App.xcodeproj`) typed after `xcloom build|test|archive|testflight|run`, and a
//! missing subcommand.
//!
//! The xcodebuild translation runs only after clap has already rejected the command line with an
//! unknown argument, so a valid command is never reinterpreted.

use std::ffi::OsString;
use xcloom_core::config::ApplePlatform;

/// Subcommands whose flags mirror `xcodebuild` options.
const COMMANDS: &[&str] = &["build", "test", "archive", "testflight", "run"];

/// xcodebuild actions sometimes typed after the flags (`-scheme App build`).
const XCODEBUILD_ACTIONS: &[&str] = &[
    "build",
    "test",
    "archive",
    "clean",
    "analyze",
    "build-for-testing",
    "test-without-building",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XcodebuildFlag {
    Scheme,
    Configuration,
    Project,
    Workspace,
    Destination,
    Sdk,
}

impl XcodebuildFlag {
    /// `-scheme` style always; the double-dash form only for flags xcloom does not have under
    /// that name (`--scheme` and `--configuration` are real xcloom flags).
    fn parse(token: &str) -> Option<(Self, Option<&str>)> {
        let (name, inline) = match token.strip_prefix("--") {
            Some(rest) => match rest.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (rest, None),
            },
            None => (token.strip_prefix('-')?, None),
        };
        let double = token.starts_with("--");
        let flag = match name {
            "scheme" if !double => Self::Scheme,
            "configuration" if !double => Self::Configuration,
            "project" => Self::Project,
            "workspace" => Self::Workspace,
            "destination" => Self::Destination,
            "sdk" => Self::Sdk,
            _ => return None,
        };
        Some((flag, inline))
    }
}

/// An xcodebuild-style command line and the xcloom command that does the same.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct XcodebuildFlagHint {
    subcommand: String,
    flags: Vec<String>,
    typed: String,
    suggested: String,
}

impl XcodebuildFlagHint {
    fn headline(&self) -> String {
        let flags: Vec<String> = self.flags.iter().map(|f| format!("`{f}`")).collect();
        format!(
            "xcloom {} does not take xcodebuild flags ({})",
            self.subcommand,
            flags.join(", ")
        )
    }

    /// One line, for `--json` `error.message`.
    pub(crate) fn message(&self) -> String {
        format!("{}; use: {}", self.headline(), self.suggested)
    }

    /// The text-mode error body (clap prints the `error:` prefix).
    pub(crate) fn render(&self) -> String {
        format!(
            "{}\n  you typed: {}\n  use:       {}",
            self.headline(),
            self.typed,
            self.suggested
        )
    }
}

fn quote(s: &str) -> String {
    shlex::try_quote(s).map_or_else(|_| s.to_string(), |q| q.into_owned())
}

/// A value the user still has to fill in (`<PLATFORM>`, `<sim|macos|physical|UDID>`): shown
/// as is, like the `<path/to/App>` placeholders in `next_command`, since quoting it would make
/// it look like a literal value.
fn is_template_slot(s: &str) -> bool {
    s.len() > 2
        && s.starts_with('<')
        && s.ends_with('>')
        && s[1..s.len() - 1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '|' | '-' | '/' | '.'))
}

/// `generic/platform=iOS Simulator` or `platform=iOS Simulator,id=...,name=iPhone 17`.
struct Destination {
    platform: Option<ApplePlatform>,
    id: Option<String>,
    name: Option<String>,
}

fn destination_platform(value: &str) -> Option<ApplePlatform> {
    let lower = value.trim().to_ascii_lowercase();
    match lower.strip_suffix(" simulator") {
        Some("ios") => Some(ApplePlatform::IosSimulator),
        Some(base) => base.parse().ok(),
        None => lower.parse().ok(),
    }
}

fn parse_destination(spec: &str) -> Destination {
    let mut d = Destination {
        platform: None,
        id: None,
        name: None,
    };
    for part in spec.split(',') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim() {
            "platform" | "generic/platform" => d.platform = destination_platform(v),
            "id" => d.id = Some(v.trim().to_string()),
            "name" => d.name = Some(v.trim().to_string()),
            _ => {}
        }
    }
    d
}

/// `-sdk iphonesimulator`, `-sdk iphoneos18.2`, `-sdk macosx`.
fn sdk_platform(sdk: &str) -> Option<ApplePlatform> {
    let name = sdk.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    ApplePlatform::from_sdk_platform_name(name).or_else(|| name.parse().ok())
}

/// `xcloom run --device` value for a platform.
fn run_device(p: Option<ApplePlatform>) -> &'static str {
    match p {
        Some(ApplePlatform::IosSimulator) | None => "sim",
        Some(ApplePlatform::MacOs) => "macos",
        Some(ApplePlatform::Ios) => "physical",
        Some(_) => "<sim|macos|physical|UDID>",
    }
}

/// Builds the translated flags for one xcodebuild flag and its value.
struct Translator<'a> {
    subcommand: &'a str,
    out: Vec<String>,
    has_repo: bool,
    has_target: bool,
}

impl Translator<'_> {
    fn push(&mut self, flag: &str, value: &str) {
        self.out.push(flag.to_string());
        self.out.push(if is_template_slot(value) {
            value.to_string()
        } else {
            quote(value)
        });
    }

    fn platform(&mut self, p: Option<ApplePlatform>, id: Option<&str>, name: Option<&str>) {
        if self.has_target {
            return;
        }
        self.has_target = true;
        if self.subcommand == "run" {
            match id {
                Some(id) => self.push("--device", id),
                None => {
                    self.push("--device", run_device(p));
                    if let Some(n) = name {
                        self.push("--device-type", n);
                    }
                }
            }
            return;
        }
        self.push("--platform", p.map_or("<PLATFORM>", |p| p.as_str()));
        if self.subcommand == "test" {
            match (id, name) {
                (Some(id), _) => self.push("--udid", id),
                (None, Some(n)) => self.push("--device-type", n),
                (None, None) => {}
            }
        }
    }

    fn flag(&mut self, flag: XcodebuildFlag, value: &str) {
        match flag {
            XcodebuildFlag::Scheme => self.push("--scheme", value),
            XcodebuildFlag::Configuration => self.push("--configuration", value),
            XcodebuildFlag::Project | XcodebuildFlag::Workspace => {
                if !self.has_repo {
                    self.has_repo = true;
                    let dir = std::path::Path::new(value)
                        .parent()
                        .map(|p| p.display().to_string())
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| ".".to_string());
                    self.push("--repo", &dir);
                }
            }
            XcodebuildFlag::Destination => {
                let d = parse_destination(value);
                self.platform(d.platform, d.id.as_deref(), d.name.as_deref());
            }
            XcodebuildFlag::Sdk => self.platform(sdk_platform(value), None, None),
        }
    }
}

/// The xcloom equivalent of an xcodebuild-style command line, or `None` when `argv` has no
/// xcodebuild flag after a supported subcommand.
pub(crate) fn xcodebuild_flag_hint(argv: &[OsString]) -> Option<XcodebuildFlagHint> {
    // xcodebuild's own long spellings (`--project`, `--workspace`, ...) are translated below, so
    // their values are not secrets to hide.
    let args = redacted_args(&command_args(argv), |f| {
        XcodebuildFlag::parse(&format!("--{f}")).is_some()
    });
    let sub_idx = args.iter().position(|a| !a.starts_with('-'))?;
    let subcommand = args[sub_idx].as_str();
    if !COMMANDS.contains(&subcommand) {
        return None;
    }
    let mut t = Translator {
        subcommand,
        out: args[..=sub_idx].iter().map(|a| quote(a)).collect(),
        has_repo: args
            .iter()
            .any(|a| a == "--repo" || a.starts_with("--repo=")),
        has_target: false,
    };
    let mut flags = Vec::new();
    let mut i = sub_idx + 1;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            t.out.extend(args[i..].iter().map(|a| quote(a)));
            break;
        }
        if let Some((flag, inline)) = XcodebuildFlag::parse(tok) {
            let next = args.get(i + 1).filter(|v| !v.starts_with('-'));
            let value = match (inline, next) {
                (Some(v), _) => v.to_string(),
                (None, Some(v)) => {
                    i += 1;
                    v.clone()
                }
                (None, None) => "<VALUE>".to_string(),
            };
            flags.push(tok.split('=').next().unwrap_or(tok).to_string());
            t.flag(flag, &value);
        } else {
            let prev_takes_value = i > sub_idx + 1 && {
                let prev = args[i - 1].as_str();
                prev.starts_with("--") && !prev.contains('=')
            };
            if !(XCODEBUILD_ACTIONS.contains(&tok) && !prev_takes_value) {
                t.out.push(quote(tok));
            }
        }
        i += 1;
    }
    if flags.is_empty() {
        return None;
    }
    let typed = std::iter::once("xcloom".to_string())
        .chain(args.iter().map(|a| quote(a)))
        .collect::<Vec<_>>()
        .join(" ");
    let suggested = std::iter::once("xcloom".to_string())
        .chain(t.out)
        .collect::<Vec<_>>()
        .join(" ");
    Some(XcodebuildFlagHint {
        subcommand: subcommand.to_string(),
        flags,
        typed,
        suggested,
    })
}

/// Message for a command group run without its subcommand (`xcloom --json`, `xcloom sim
/// --json`). clap's own message lists every subcommand, internal ones included.
pub(crate) fn missing_subcommand_message(argv: &[OsString]) -> String {
    let path: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .take_while(|a| a != "--")
        .filter(|a| !a.starts_with('-'))
        .collect();
    if path.is_empty() {
        return "no command given; run `xcloom --help` to list the commands".to_string();
    }
    let cmd = format!("xcloom {}", path.join(" "));
    format!("`{cmd}` needs a subcommand; run `{cmd} --help` to list them")
}

/// The command an agent runs after clap rejected `argv` (`error.next_command`): the xcloom form
/// of an xcodebuild-style command line; the same command line with clap's suggested value, flag
/// or subcommand in place of the rejected one; otherwise `xcloom <subcommand> --help`.
pub(crate) fn usage_next_command(e: &clap::Error, argv: &[OsString]) -> String {
    use clap::error::{ContextKind, ErrorKind};
    if e.kind() == ErrorKind::UnknownArgument
        && let Some(hint) = xcodebuild_flag_hint(argv)
    {
        return hint.suggested;
    }
    let args = command_args(argv);
    if let Some(unknown) = UnknownSubcommand::with_hidden_suggestion(e, argv) {
        return match unknown.visible.as_slice() {
            [good] => replace_token(&args, &unknown.typed, good).map(|f| command_line(&f)),
            _ => None,
        }
        .unwrap_or_else(|| format!("xcloom {}--help", subcommand_path(&args)));
    }
    let (rejected, suggested) = match e.kind() {
        ErrorKind::InvalidValue => (ContextKind::InvalidValue, ContextKind::SuggestedValue),
        ErrorKind::UnknownArgument => (ContextKind::InvalidArg, ContextKind::SuggestedArg),
        ErrorKind::InvalidSubcommand => (
            ContextKind::InvalidSubcommand,
            ContextKind::SuggestedSubcommand,
        ),
        _ => return format!("xcloom {}--help", subcommand_path(&args)),
    };
    let fixed = context_string(e, rejected)
        .zip(context_string(e, suggested))
        // A suggested flag the command line already has would be given twice.
        .filter(|(_, good)| e.kind() != ErrorKind::UnknownArgument || !has_flag(&args, good))
        .and_then(|(bad, good)| replace_token(&args, &bad, &good));
    match fixed {
        Some(fixed) => command_line(&fixed),
        None => format!("xcloom {}--help", subcommand_path(&args)),
    }
}

/// `xcloom <args>` quoted for a shell. Redacted after a fix, so the value of a misspelled
/// `--tokn` is hidden too.
fn command_line(args: &[String]) -> String {
    let quoted: Vec<String> = redacted_args(args, |_| false)
        .iter()
        .map(|a| quote(a))
        .collect();
    format!("xcloom {}", quoted.join(" "))
}

/// argv without the program name.
fn command_args(argv: &[OsString]) -> Vec<String> {
    argv.iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// `args` already contains `flag`, alone or as `flag=value`.
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        a == flag
            || a.strip_prefix(flag)
                .is_some_and(|rest| rest.starts_with('='))
    })
}

/// `args` with secret values replaced (see [`crate::sensitive_args::redact_command_args`]):
/// values of sensitive flags, and of long flags that neither the addressed (sub)command defines
/// nor `also_known` accepts.
fn redacted_args(args: &[String], also_known: impl Fn(&str) -> bool) -> Vec<String> {
    let mut cmd = crate::help_groups::grouped_command(true);
    let mut known: Vec<String> = Vec::new();
    let collect = |c: &clap::Command, known: &mut Vec<String>| {
        for a in c.get_arguments() {
            known.extend(a.get_long().map(str::to_string));
            known.extend(
                a.get_all_aliases()
                    .into_iter()
                    .flatten()
                    .map(str::to_string),
            );
        }
    };
    collect(&cmd, &mut known);
    for arg in args.iter().filter(|a| !a.starts_with('-')) {
        let Some(sub) = cmd.find_subcommand(arg).cloned() else {
            break;
        };
        collect(&sub, &mut known);
        cmd = sub;
    }
    crate::sensitive_args::redact_command_args(args, |flag| {
        also_known(flag) || known.iter().any(|k| k == flag)
    })
}

/// A clap error context value that is one string.
fn context_string(e: &clap::Error, kind: clap::error::ContextKind) -> Option<String> {
    use clap::error::ContextValue;
    match e.get(kind)? {
        ContextValue::String(s) => Some(s.clone()),
        ContextValue::Strings(v) if v.len() == 1 => v.first().cloned(),
        _ => None,
    }
}

/// `args` with the first `bad` token (or the value of a `--flag=bad` token) replaced by `good`.
fn replace_token(args: &[String], bad: &str, good: &str) -> Option<Vec<String>> {
    let pos = args.iter().take_while(|a| *a != "--").position(|a| {
        a == bad
            || a.split_once('=')
                .is_some_and(|(f, v)| f.starts_with("--") && v == bad)
    })?;
    let mut out = args.to_vec();
    out[pos] = match out[pos].split_once('=') {
        Some((flag, _)) if out[pos] != bad => format!("{flag}={good}"),
        _ => good.to_string(),
    };
    Some(out)
}

/// An unknown subcommand for which clap suggested a hidden one. clap's suggestions include
/// subcommands marked `hide = true` (`__sim-lease-helper` for `sim-lease-helper`), which are
/// internal and never offered to a user.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnknownSubcommand {
    /// The word clap rejected.
    pub(crate) typed: String,
    /// clap's suggestions without the hidden subcommands, in clap's order.
    pub(crate) visible: Vec<String>,
}

impl UnknownSubcommand {
    /// `Some` for an `InvalidSubcommand` error with at least one hidden suggestion, which xcloom
    /// then words itself; `None` leaves the error to clap.
    pub(crate) fn with_hidden_suggestion(e: &clap::Error, argv: &[OsString]) -> Option<Self> {
        use clap::error::{ContextKind, ContextValue, ErrorKind};
        if e.kind() != ErrorKind::InvalidSubcommand {
            return None;
        }
        let typed = context_string(e, ContextKind::InvalidSubcommand)?;
        let suggested: Vec<String> = match e.get(ContextKind::SuggestedSubcommand)? {
            ContextValue::String(s) => vec![s.clone()],
            ContextValue::Strings(v) => v.clone(),
            _ => return None,
        };
        let hidden = hidden_subcommands_at(argv, &typed);
        let visible: Vec<String> = suggested
            .iter()
            .filter(|s| !hidden.contains(s))
            .cloned()
            .collect();
        (visible.len() < suggested.len()).then_some(Self { typed, visible })
    }

    /// The error and clap's tip, without the hidden suggestions.
    fn text(&self) -> String {
        let quoted: Vec<String> = self.visible.iter().map(|s| format!("'{s}'")).collect();
        let tip = match quoted.as_slice() {
            [] => String::new(),
            [one] => format!("\n\n  tip: a similar subcommand exists: {one}"),
            many => format!(
                "\n\n  tip: some similar subcommands exist: {}",
                many.join(", ")
            ),
        };
        format!("unrecognized subcommand '{}'{tip}", self.typed)
    }

    /// The terminal text, laid out like clap's.
    pub(crate) fn render(&self) -> String {
        format!("{}\n\nFor more information, try '--help'.", self.text())
    }

    /// One line for `--json` `message`, like clap's errors there.
    pub(crate) fn message(&self) -> String {
        self.text().split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

/// Names of the subcommands marked `hide = true` (or named `__*`) under the command that `argv`
/// addresses `typed` to: walks the words before `typed` down the command tree, skipping flags and
/// their values (words that name no subcommand).
fn hidden_subcommands_at(argv: &[OsString], typed: &str) -> Vec<String> {
    let mut cmd = <crate::Cli as clap::CommandFactory>::command();
    for arg in command_args(argv) {
        if arg == typed || arg == "--" {
            break;
        }
        if let Some(sub) = cmd.find_subcommand(&arg).cloned() {
            cmd = sub;
        }
    }
    cmd.get_subcommands()
        .filter(|s| s.is_hide_set() || s.get_name().starts_with("__"))
        .map(|s| s.get_name().to_string())
        .collect()
}

/// The subcommands at the start of `args` (`sim screenshot `), each followed by a space; empty
/// when the first word is not a subcommand.
fn subcommand_path(args: &[String]) -> String {
    let mut cmd = crate::help_groups::grouped_command(true);
    let mut path = String::new();
    for arg in args.iter().filter(|a| !a.starts_with('-')) {
        let Some(sub) = cmd.find_subcommand(arg).cloned() else {
            break;
        };
        path.push_str(sub.get_name());
        path.push(' ');
        cmd = sub;
    }
    path
}

#[cfg(test)]
#[path = "usage_hints_tests.rs"]
mod tests;
