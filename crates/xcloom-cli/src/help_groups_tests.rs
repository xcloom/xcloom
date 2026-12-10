use super::*;
use std::collections::BTreeSet;

fn completion_script(shell: clap_complete::Shell) -> String {
    let mut cmd = completion_command();
    let mut buf = Vec::new();
    clap_complete::generate(shell, &mut cmd, "xcloom", &mut buf);
    String::from_utf8(buf).unwrap()
}

#[test]
fn completions_offer_help_all_commands_and_nothing_internal_or_hidden() {
    use clap_complete::Shell;
    for shell in [Shell::Zsh, Shell::Bash, Shell::Fish] {
        let text = completion_script(shell);
        for absent in [
            "sim-lease-helper",
            "process-watchdog",
            // `xcloom tunnel ... --host-secret-hex` and `xcloom device runner serve` are hidden.
            "host-secret-hex",
            "supervisor process",
        ] {
            assert!(
                !text.contains(absent),
                "{shell}: completions offer {absent}"
            );
        }
        for present in ["stamp-archive", "build", "hot", "platform", "scheme"] {
            assert!(
                text.contains(present),
                "{shell}: completions miss {present}"
            );
        }
    }
    // The top level offers exactly what `xcloom help --all` lists.
    let offered: BTreeSet<String> = completion_command()
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    let help_all: BTreeSet<String> = crate::Cli::command()
        .get_subcommands()
        .filter(|s| !is_internal(s.get_name()) && !s.is_hide_set())
        .map(|s| s.get_name().to_string())
        .collect();
    assert_eq!(offered, help_all);
}

#[test]
fn every_sim_subcommand_is_in_exactly_one_help_group() {
    let cmd = crate::Cli::command();
    let sim = cmd.find_subcommand("sim").unwrap();
    let mut seen = BTreeSet::new();
    for name in SIM_HELP_GROUPS.iter().flat_map(|(_, n)| n.iter()) {
        assert!(seen.insert(*name), "`sim {name}` is in two groups");
        assert!(
            sim.find_subcommand(name).is_some(),
            "group names unknown `sim {name}`"
        );
    }
    for name in SIM_HIDDEN {
        assert!(!seen.contains(name), "`sim {name}` is hidden and grouped");
    }
    for sub in sim.get_subcommands().filter(|s| !s.is_hide_set()) {
        assert!(
            seen.contains(sub.get_name()) || SIM_HIDDEN.contains(&sub.get_name()),
            "`sim {}` has no help group",
            sub.get_name()
        );
    }
    let help = grouped_command(false)
        .find_subcommand_mut("sim")
        .unwrap()
        .render_help()
        .to_string();
    for (title, _) in SIM_HELP_GROUPS {
        assert!(help.contains(&format!("\n{title}:\n")), "{help}");
    }
    assert!(!help.contains("\nCommands:\n"), "{help}");
    // The lease starts the reaper itself; it is not listed but still runs.
    assert!(!help.contains("reap-daemon"), "{help}");
    let argv: Vec<std::ffi::OsString> = ["xcloom", "sim", "reap-daemon", "--help"]
        .iter()
        .map(Into::into)
        .collect();
    let err = parse_cli(&argv).err().expect("--help exits through clap");
    assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp, "{err}");
}

/// Root, `sim` and `build` help use one heading style: sentence case.
#[test]
fn help_headings_are_sentence_case() {
    let build_titles = BUILD_HELP_HEADINGS.iter().map(|(t, _)| *t);
    let titles = HELP_GROUPS
        .iter()
        .chain(CORE_GROUPS)
        .chain(SIM_HELP_GROUPS)
        .map(|(t, _)| *t)
        .chain(build_titles)
        .chain([LOW_LEVEL_HEADING, CACHE_ALIASES_HEADING]);
    for title in titles {
        for (i, word) in title.split(' ').enumerate() {
            let first = word.chars().next().unwrap_or(' ');
            // Later words are lower case unless they are acronyms or names (CI, TestFlight).
            let acronym_or_name = word.len() > 1 && word.chars().skip(1).any(|c| c.is_uppercase());
            assert!(
                i == 0 || !first.is_uppercase() || acronym_or_name || word.starts_with('('),
                "heading `{title}` is not sentence case"
            );
        }
    }
}

#[test]
fn every_build_archive_testflight_flag_has_a_heading() {
    let all_ids: BTreeSet<&str> = BUILD_HELP_HEADINGS
        .iter()
        .flat_map(|(_, ids)| ids.iter().copied())
        .collect();
    let root = grouped_command(false);
    let mut used = BTreeSet::new();
    for name in BUILD_LIKE {
        let sub = root.find_subcommand(name).unwrap();
        for arg in sub.get_arguments().filter(|a| !a.is_hide_set()) {
            let id = arg.get_id().as_str();
            used.insert(id.to_string());
            assert!(
                arg.get_help_heading().is_some(),
                "`xcloom {name} --{}` has no help heading; add `{id}` to BUILD_HELP_HEADINGS",
                arg.get_long().unwrap_or(id)
            );
        }
    }
    for id in all_ids {
        assert!(
            used.contains(id),
            "BUILD_HELP_HEADINGS names unknown flag `{id}`"
        );
    }
}

#[test]
fn help_pages_fit_the_help_width_and_color_headings() {
    let mut root = grouped_command_at(false, PIPE_HELP_WIDTH);
    let mut pages = vec![("".to_string(), root.render_help())];
    for name in [
        "build",
        "archive",
        "testflight",
        "sim",
        "test",
        "run",
        "hot",
    ] {
        let sub = root.find_subcommand_mut(name).unwrap();
        pages.push((name.to_string(), sub.render_help()));
    }
    for (name, page) in &pages {
        for line in page.to_string().lines() {
            assert!(
                line.len() <= PIPE_HELP_WIDTH,
                "`xcloom {name} --help` line is {} columns: {line}",
                line.len()
            );
        }
    }
    let build = &pages[1].1;
    assert!(build.to_string().contains("\nProject:\n"), "{build}");
    let header = STYLES.get_header();
    let colored = format!("{}Project:{}", header.render(), header.render_reset());
    assert!(build.ansi().to_string().contains(&colored));
}

#[test]
fn wrap_breaks_at_the_help_width_with_a_hanging_indent() {
    let text = "word ".repeat(40);
    let wrapped = wrap(&text, 10, 100);
    let lines: Vec<&str> = wrapped.lines().collect();
    assert!(lines.len() > 1);
    assert!(lines[0].len() + 10 <= 100);
    for l in &lines[1..] {
        assert!(l.starts_with(&" ".repeat(10)) && !l.starts_with(&" ".repeat(11)));
        assert!(l.len() <= 100);
    }
    assert_eq!(wrap("short text", 10, 100), "short text");
}

/// Long flags of `cmd`, `--help` excluded.
fn long_flags(cmd: &Command) -> BTreeSet<String> {
    cmd.get_arguments()
        .filter_map(|a| a.get_long())
        .filter(|l| *l != "help")
        .map(str::to_string)
        .collect()
}

#[test]
fn older_cache_commands_are_hidden_and_their_cache_subcommands_take_every_flag() {
    let root = grouped_command(false);
    let cache = root.find_subcommand("cache").unwrap();
    // Each older command (or older subcommand) and the `cache` subcommand that replaces it.
    let pairs: [(&[&str], &str); 5] = [
        (&["cache-why"], "why"),
        (&["cas-gc"], "gc"),
        (&["cas", "sync-direct"], "sync"),
        (&["cas", "serve"], "serve"),
        (&["cas-serve"], "serve-plugin"),
    ];
    for (old_path, new) in pairs {
        let top = root.find_subcommand(old_path[0]).unwrap();
        assert!(top.is_hide_set(), "`{}` shows in --help", old_path[0]);
        assert!(
            CACHE_ALIASES
                .iter()
                .any(|(o, n)| *o == old_path[0] && n.contains(new)),
            "CACHE_ALIASES does not map `{}` to `cache {new}`",
            old_path[0]
        );
        let old = old_path[1..]
            .iter()
            .fold(top, |c, n| c.find_subcommand(n).unwrap());
        let new_cmd = cache
            .find_subcommand(new)
            .unwrap_or_else(|| panic!("`cache {new}` missing"));
        let missing: Vec<String> = long_flags(old)
            .difference(&long_flags(new_cmd))
            .cloned()
            .collect();
        assert!(
            missing.is_empty(),
            "`cache {new}` lacks flags of `{}`: {missing:?}",
            old_path.join(" ")
        );
    }
    // Every alias is covered above, and the root page lists only `cache`.
    assert_eq!(CACHE_ALIASES.len(), 4);
    let help = root.clone().render_help().to_string();
    assert!(help.contains("\n  cache "), "{help}");
    for (old, _) in CACHE_ALIASES {
        assert!(
            !help.contains(&format!("\n  {old} ")),
            "{old} listed:\n{help}"
        );
    }
    // Scripts keep working: the older names parse to the same commands.
    for argv in [
        &[
            "xcloom",
            "cas-serve",
            "--socket-path",
            "/tmp/s",
            "--l1-dir",
            "/tmp/l1",
        ][..],
        &[
            "xcloom",
            "cache",
            "serve-plugin",
            "--socket-path",
            "/tmp/s",
            "--l1-dir",
            "/tmp/l1",
        ],
        &["xcloom", "cas", "sync-direct", "--help"],
        &["xcloom", "cas-gc", "--max-gb", "1"],
    ] {
        let argv: Vec<std::ffi::OsString> = argv.iter().map(Into::into).collect();
        match parse_cli(&argv) {
            Ok(_) => {}
            Err(e) => assert_eq!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp,
                "{argv:?}: {e}"
            ),
        }
    }
}

/// Root help follows the terminal: no line wider than the width it is given, and a wide terminal
/// gets longer lines than the old fixed 100 columns.
#[test]
fn root_help_wraps_at_the_terminal_width() {
    for columns in [60, 100, 160] {
        for all in [false, true] {
            let page = grouped_command_at(all, columns).render_help().to_string();
            for line in page.lines() {
                assert!(
                    line.len() <= columns,
                    "{columns} columns, all={all}: {} wide: {line}",
                    line.len()
                );
            }
        }
    }
    let wide = grouped_command_at(true, 160).render_help().to_string();
    assert!(wide.lines().any(|l| l.len() > 100), "{wide}");
    let narrow = grouped_command_at(true, 100).render_help().to_string();
    assert!(narrow.lines().count() > wide.lines().count());
}

#[test]
fn root_help_lists_the_core_commands_and_ends_with_start_here() {
    let core: Vec<&str> = CORE_GROUPS
        .iter()
        .flat_map(|(_, n)| n.iter().copied())
        .collect();
    assert_eq!(core.len(), 19, "{core:?}");
    assert!(core.contains(&"verify"), "verify must be in core help");
    let all: BTreeSet<&str> = HELP_GROUPS
        .iter()
        .flat_map(|(_, n)| n.iter().copied())
        .collect();
    for name in &core {
        assert!(
            all.contains(name),
            "core `{name}` is missing from help --all"
        );
    }
    let page = grouped_command_at(false, 100).render_help().to_string();
    let listed: Vec<&str> = page
        .lines()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .filter(|l| !l.trim_start().starts_with('-'))
        .filter_map(|l| l.split_whitespace().next())
        .filter(|w| *w != "xcloom")
        .collect();
    assert_eq!(listed, core, "{page}");
    let tail: Vec<&str> = page.trim_end().lines().rev().take(4).collect();
    assert_eq!(
        tail,
        [
            "  xcloom build   build the app",
            "  xcloom init    set up this repository and your coding agent",
            "  xcloom doctor  check Xcode, simulators and signing on this Mac",
            "Start here:",
        ],
        "{page}"
    );
}

/// `xcloom version` prints what `--version` prints and appears in no help page or completion.
#[test]
fn version_subcommand_is_hidden_and_parses() {
    let argv: Vec<std::ffi::OsString> = ["xcloom", "version"].iter().map(Into::into).collect();
    let cli = parse_cli(&argv).expect("xcloom version parses");
    assert!(matches!(
        cli.cmd,
        crate::Commands::Ops(crate::OpsCommands::Version)
    ));
    for all in [false, true] {
        let page = grouped_command_at(all, 100).render_help().to_string();
        assert!(!page.contains("\n  version "), "{page}");
    }
    assert!(completion_command().find_subcommand("version").is_none());
    assert!(!crate::cli_subcommands_list().contains(&"version".to_string()));
}
