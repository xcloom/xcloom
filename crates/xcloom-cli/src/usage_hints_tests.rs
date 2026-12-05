use super::*;
use clap::{CommandFactory, Parser};

fn argv(args: &[&str]) -> Vec<OsString> {
    std::iter::once("xcloom")
        .chain(args.iter().copied())
        .map(OsString::from)
        .collect()
}

/// The hint for `args`, after checking clap really rejects them as an unknown argument and
/// really accepts the suggested command.
fn hint(args: &[&str]) -> XcodebuildFlagHint {
    let typed = argv(args);
    let err = crate::Cli::try_parse_from(&typed)
        .err()
        .unwrap_or_else(|| panic!("{args:?} should not parse"));
    assert_eq!(
        err.kind(),
        clap::error::ErrorKind::UnknownArgument,
        "{args:?}: {err}"
    );
    let h = xcodebuild_flag_hint(&typed).unwrap_or_else(|| panic!("no hint for {args:?}"));
    let suggested = shlex::split(&h.suggested).expect("suggested command is valid shell");
    if let Err(e) = crate::Cli::try_parse_from(&suggested) {
        panic!("suggested `{}` does not parse: {e}", h.suggested);
    }
    h
}

#[test]
fn single_dash_xcodebuild_flags_become_the_exact_xcloom_command() {
    let h = hint(&["build", "-scheme", "BenchShowcase"]);
    assert_eq!(
        h.render(),
        "xcloom build does not take xcodebuild flags (`-scheme`)\n  \
         you typed: xcloom build -scheme BenchShowcase\n  \
         use:       xcloom build --scheme BenchShowcase"
    );
    assert_eq!(
        h.message(),
        "xcloom build does not take xcodebuild flags (`-scheme`); use: xcloom build --scheme BenchShowcase"
    );

    let h = hint(&[
        "build",
        "-workspace",
        "Apps/My App.xcworkspace",
        "-scheme",
        "My App",
        "-configuration",
        "Release",
        "-destination",
        "generic/platform=iOS Simulator",
        "build",
    ]);
    assert_eq!(
        h.suggested,
        "xcloom build --repo Apps --scheme 'My App' --configuration Release --platform ios-simulator"
    );

    let h = hint(&[
        "archive",
        "-project",
        "App.xcodeproj",
        "-sdk",
        "iphoneos18.2",
    ]);
    assert_eq!(h.suggested, "xcloom archive --repo . --platform ios");
    let h = hint(&["testflight", "-sdk", "macosx", "-scheme", "Mac"]);
    assert_eq!(
        h.suggested,
        "xcloom testflight --platform macos --scheme Mac"
    );
}

#[test]
fn double_dash_project_workspace_and_destination_are_translated_not_misdirected() {
    // clap alone suggests `--profile` and `--workspace-root` here.
    let h = hint(&["build", "--project", "App.xcodeproj"]);
    assert_eq!(h.suggested, "xcloom build --repo .");
    assert!(!h.render().contains("--profile"), "{}", h.render());
    let h = hint(&["build", "--workspace", "ios/App.xcworkspace", "--json"]);
    assert_eq!(h.suggested, "xcloom build --repo ios --json");
    let h = hint(&["build", "--destination", "platform=macOS"]);
    assert_eq!(h.suggested, "xcloom build --platform macos");
}

#[test]
fn destination_maps_to_the_device_flags_each_command_has() {
    // `build` has no device flag, only --platform.
    let h = hint(&[
        "build",
        "-destination",
        "platform=iOS Simulator,name=iPhone 17",
    ]);
    assert_eq!(h.suggested, "xcloom build --platform ios-simulator");
    let h = hint(&[
        "test",
        "-destination",
        "platform=iOS Simulator,name=iPhone 17",
    ]);
    assert_eq!(
        h.suggested,
        "xcloom test --platform ios-simulator --device-type 'iPhone 17'"
    );
    let h = hint(&[
        "test",
        "-destination",
        "platform=iOS Simulator,id=DEAD0000-0000-4000-8000-000000000001",
    ]);
    assert_eq!(
        h.suggested,
        "xcloom test --platform ios-simulator --udid DEAD0000-0000-4000-8000-000000000001"
    );
    let h = hint(&["run", "-scheme", "App", "-destination", "platform=macOS"]);
    assert_eq!(h.suggested, "xcloom run --scheme App --device macos");
    let h = hint(&["run", "-destination", "id=00008110-000A"]);
    assert_eq!(h.suggested, "xcloom run --device 00008110-000A");
}

#[test]
fn no_hint_for_valid_flags_other_commands_or_unrelated_typos() {
    assert!(xcodebuild_flag_hint(&argv(&["build", "--scheme", "App"])).is_none());
    assert!(xcodebuild_flag_hint(&argv(&["build", "--bogus"])).is_none());
    assert!(xcodebuild_flag_hint(&argv(&["preflight", "-project", "App.ipa"])).is_none());
    assert!(xcodebuild_flag_hint(&argv(&["--json"])).is_none());
}

#[test]
fn translated_commands_have_no_flag_named_like_the_xcodebuild_ones() {
    // The translation assumes these commands have no `--project`, `--workspace`,
    // `--destination` or `--sdk` of their own.
    let cli = crate::Cli::command();
    for name in COMMANDS {
        let sub = cli.find_subcommand(name).unwrap();
        for long in ["project", "workspace", "destination", "sdk"] {
            assert!(
                sub.get_arguments().all(|a| a.get_long() != Some(long)),
                "`xcloom {name}` has --{long}; update usage_hints"
            );
        }
        for long in ["scheme", "configuration"] {
            assert!(
                sub.get_arguments().any(|a| a.get_long() == Some(long)),
                "`xcloom {name}` lost --{long}; update usage_hints"
            );
        }
    }
}

#[test]
fn missing_subcommand_message_names_no_internal_commands() {
    assert_eq!(
        missing_subcommand_message(&argv(&["--json"])),
        "no command given; run `xcloom --help` to list the commands"
    );
    assert_eq!(
        missing_subcommand_message(&argv(&["sim", "--json"])),
        "`xcloom sim` needs a subcommand; run `xcloom sim --help` to list them"
    );
}

/// `next_command` for `args`, which clap must reject.
fn next_for(args: &[&str]) -> String {
    let typed = argv(args);
    let err = crate::Cli::try_parse_from(&typed)
        .err()
        .unwrap_or_else(|| panic!("{args:?} should not parse"));
    usage_next_command(&err, &typed)
}

/// A secret typed on a rejected command line never comes back in `next_command`, whether the
/// flag is spelled right, misspelled, or written as `--flag=value`, and a suggestion never
/// repeats a flag the command line already has.
#[test]
fn next_command_never_echoes_secrets_or_repeats_a_flag() {
    const SECRET: &str = "SECRETTOKENVALUE456";
    let cases: &[&[&str]] = &[
        &[
            "context",
            "add",
            "c",
            "--url",
            "https://example.test",
            "--tokn",
            SECRET,
            "--json",
        ],
        &[
            "context",
            "add",
            "c",
            "--url",
            "https://example.test",
            "--tokn=SECRETTOKENVALUE456",
        ],
        &[
            "context",
            "add",
            "c",
            "--url",
            "https://example.test",
            "--token=SECRETTOKENVALUE456",
            "--bogus",
        ],
        &[
            "context",
            "add",
            "c",
            "--token",
            SECRET,
            "--tokne-file",
            "x",
            "--json",
        ],
        &["build", "-scheme", "App", "--token", SECRET],
    ];
    for args in cases {
        let next = next_for(args);
        assert!(!next.contains(SECRET), "{args:?} -> {next}");
        let words = shlex::split(&next).unwrap_or_else(|| panic!("not shell words: {next}"));
        for (i, w) in words
            .iter()
            .enumerate()
            .filter(|(_, w)| w.starts_with("--"))
        {
            let name = w.split('=').next().unwrap();
            assert!(
                !words[i + 1..]
                    .iter()
                    .any(|o| o.split('=').next() == Some(name)),
                "{args:?} repeats {name}: {next}"
            );
        }
    }
    // The fixed command still runs once the placeholder is replaced.
    assert_eq!(
        next_for(&[
            "context",
            "add",
            "c",
            "--url",
            "https://example.test",
            "--tokn",
            SECRET,
            "--json"
        ]),
        "xcloom context add c --url https://example.test --token '<redacted>' --json"
    );
    assert_eq!(
        next_for(&[
            "context",
            "add",
            "c",
            "--token",
            SECRET,
            "--tokne-file",
            "x",
            "--json"
        ]),
        "xcloom context add --help"
    );
}

/// Values the user still has to choose stay bare `<...>` placeholders, like `<path/to/App>` in
/// `next_command`; real values are still shell-quoted.
#[test]
fn placeholders_are_not_shell_quoted_but_values_are() {
    let suggested = |args: &[&str]| xcodebuild_flag_hint(&argv(args)).unwrap().suggested;
    assert_eq!(
        suggested(&["build", "-sdk", "somethingos"]),
        "xcloom build --platform <PLATFORM>"
    );
    assert_eq!(
        suggested(&["build", "-scheme"]),
        "xcloom build --scheme <VALUE>"
    );
    assert_eq!(
        suggested(&["run", "-destination", "platform=tvOS"]),
        "xcloom run --device <sim|macos|physical|UDID>"
    );
    assert_eq!(
        suggested(&["build", "-scheme", "My App"]),
        "xcloom build --scheme 'My App'"
    );
    assert_eq!(
        suggested(&["build", "-scheme", "<App>;rm"]),
        "xcloom build --scheme '<App>;rm'"
    );
}

/// Runs `f` on a thread with room for the full debug `Cli` (about 1.94 MiB of stack).
fn on_big_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// clap suggests subcommands marked `hide = true` too; xcloom drops them from the error, the
/// `--json` message and `next_command`, keeps clap's visible suggestions, and the hidden
/// commands still run.
#[test]
fn typos_near_hidden_subcommands_never_suggest_them() {
    on_big_stack(|| {
        let cases: &[(&[&str], &[&str])] = &[
            (&["sim-lease-helper"], &["sim"]),
            (&["__sim-lease"], &["sim"]),
            (&["sim-lease-helpr"], &["sim"]),
            (&["process-watchdog"], &[]),
            (&["__process-watch"], &[]),
            (&["__process-watchdg"], &[]),
            // A hidden subcommand below the root (`device runner serve`).
            (&["device", "runner", "serv"], &[]),
        ];
        for (args, visible) in cases {
            let typed = argv(args);
            let err = crate::help_groups::parse_cli(&typed)
                .err()
                .unwrap_or_else(|| panic!("{args:?} should not parse"));
            let clap_text = err.render().to_string();
            assert!(
                clap_text.contains("'__") || clap_text.contains("'serve'"),
                "{args:?}: clap no longer suggests the hidden command, so this test checks nothing: {clap_text}"
            );
            let unknown = UnknownSubcommand::with_hidden_suggestion(&err, &typed)
                .unwrap_or_else(|| panic!("{args:?}: hidden suggestion not caught"));
            assert_eq!(unknown.visible, *visible, "{args:?}");
            let next = usage_next_command(&err, &typed);
            for shown in [unknown.render(), unknown.message(), next.clone()] {
                assert!(
                    !shown.contains("__sim-lease-helper")
                        && !shown.contains("__process-watchdog")
                        && !shown.contains("'serve'"),
                    "{args:?}: {shown}"
                );
            }
            match visible {
                [one] => assert_eq!(next, format!("xcloom {one}"), "{args:?}"),
                _ => assert!(next.ends_with("--help"), "{args:?}: {next}"),
            }
        }

        // An ordinary typo keeps clap's own error and suggestion.
        let typed = argv(&["simm"]);
        let err = crate::help_groups::parse_cli(&typed).err().unwrap();
        assert_eq!(
            UnknownSubcommand::with_hidden_suggestion(&err, &typed),
            None
        );
        assert_eq!(usage_next_command(&err, &typed), "xcloom sim");

        // The hidden commands themselves still parse.
        for args in [
            &["__sim-lease-helper", "cleanup"][..],
            &["__process-watchdog", "--help-internal"][..],
            &["device", "runner", "serve", "--state", "s.json"][..],
        ] {
            if let Err(e) = crate::help_groups::parse_cli(&argv(args)) {
                panic!("{args:?} must still parse: {e}");
            }
        }
    });
}
