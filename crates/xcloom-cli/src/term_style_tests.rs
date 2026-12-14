use super::*;

#[test]
fn live_status_needs_an_erasable_terminal_and_no_json() {
    assert!(live_status_allowed(TTY, false));
    assert!(
        live_status_allowed(
            TermEnv {
                no_color: true,
                ..TTY
            },
            false
        ),
        "NO_COLOR only removes color"
    );
    assert!(live_status_allowed(TermEnv { ci: true, ..TTY }, false));
    assert!(!live_status_allowed(TTY, true), "--json");
    assert!(!live_status_allowed(TermEnv { dumb: true, ..TTY }, false));
    assert!(!live_status_allowed(TermEnv::default(), false), "pipe");
}

#[test]
fn live_frame_erases_fits_the_width_and_returns_to_column_zero() {
    assert_eq!(live_line_frame("Building", 80), "\r\x1b[2KBuilding\r");
    assert_eq!(live_line_frame("Building App", 6), "\r\x1b[2KBuild\r");
    assert_eq!(live_line_frame("ÄÖÜ", 3), "\r\x1b[2KÄÖ\r", "cuts on chars");
    assert_eq!(live_line_frame("x", 0), "\r\x1b[2Kx\r");
}

#[test]
fn status_mark_colors_only_on_a_color_terminal() {
    assert_eq!(status_mark(true, TTY), "\x1b[32m✓\x1b[0m");
    assert_eq!(status_mark(false, TTY), "\x1b[31m✗\x1b[0m");
    for env in [
        TermEnv::default(),
        TermEnv {
            no_color: true,
            ..TTY
        },
        TermEnv { dumb: true, ..TTY },
    ] {
        assert_eq!(status_mark(true, env), "✓", "{env:?}");
        assert_eq!(status_mark(false, env), "✗", "{env:?}");
    }
}

#[test]
fn tilde_path_only_abbreviates_the_home_prefix() {
    let home = std::path::Path::new("/Users/dev");
    assert_eq!(
        tilde_path("/Users/dev/.cache/x/App.app", Some(home)),
        "~/.cache/x/App.app"
    );
    assert_eq!(tilde_path("/Users/dev", Some(home)), "~");
    assert_eq!(
        tilde_path("/Users/developer/App.app", Some(home)),
        "/Users/developer/App.app"
    );
    assert_eq!(tilde_path("/tmp/App.app", Some(home)), "/tmp/App.app");
    assert_eq!(
        tilde_path(
            "/Users/dev/App.app",
            Some(std::path::Path::new("/Users/dev/"))
        ),
        "~/App.app"
    );
    assert_eq!(tilde_path("/x/App.app", None), "/x/App.app");
}

/// HOME given through a symlink still abbreviates a path that was canonicalized on the way
/// (and the plain spelling keeps working).
#[cfg(unix)]
#[test]
fn tilde_path_matches_a_symlinked_home_by_its_canonical_path() {
    let td = tempfile::tempdir().unwrap();
    let real = td.path().canonicalize().unwrap().join("real-home");
    std::fs::create_dir_all(real.join(".cache")).unwrap();
    let link = td.path().join("home-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let canonical_file = format!("{}/.cache/p.dylib", real.display());
    let link_file = format!("{}/.cache/p.dylib", link.display());

    assert_eq!(tilde_path(&canonical_file, Some(&link)), "~/.cache/p.dylib");
    assert_eq!(tilde_path(&link_file, Some(&link)), "~/.cache/p.dylib");
    assert_eq!(tilde_path(&real.display().to_string(), Some(&link)), "~");
    let sibling = format!("{}-other/x", real.display());
    assert_eq!(tilde_path(&sibling, Some(&link)), sibling);
}

const TTY: TermEnv = TermEnv {
    is_tty: true,
    no_color: false,
    dumb: false,
    ci: false,
};

#[test]
fn columns_prefer_a_positive_columns_env_then_the_terminal() {
    assert_eq!(columns_from(Some("80"), || Some(200)), Some(80));
    assert_eq!(columns_from(Some(" 120 "), || None), Some(120));
    for bad in ["0", "", "wide", "-5"] {
        assert_eq!(columns_from(Some(bad), || Some(100)), Some(100), "{bad:?}");
        assert_eq!(columns_from(Some(bad), || None), None, "{bad:?}");
    }
    assert_eq!(columns_from(None, || None), None);
}

#[test]
fn osc8_only_on_an_interactive_terminal() {
    let url = "https://console.example.com/builds/vx_1";
    assert_eq!(
        hyperlink(url, TTY),
        format!("\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\")
    );
    for env in [
        TermEnv {
            is_tty: false,
            ..TTY
        },
        TermEnv {
            no_color: true,
            ..TTY
        },
        TermEnv { dumb: true, ..TTY },
        TermEnv { ci: true, ..TTY },
    ] {
        assert_eq!(hyperlink(url, env), url, "{env:?}");
    }
}

#[test]
fn color_follows_tty_no_color_and_dumb_but_not_ci() {
    assert!(TTY.color());
    assert!(TermEnv { ci: true, ..TTY }.color());
    assert!(!TermEnv {
        no_color: true,
        ..TTY
    }
    .color());
    assert!(!TermEnv::default().color());
    assert_eq!(paint("ok", "32", false), "ok");
    assert_eq!(paint("ok", "32", true), "\x1b[32mok\x1b[0m");
}

#[test]
fn printable_url_rejects_escapes_and_other_schemes() {
    assert_eq!(
        printable_url(" https://c.example/builds/a "),
        Some("https://c.example/builds/a")
    );
    assert!(printable_url("https://c.example/\x1b]8;;evil").is_none());
    assert!(printable_url("javascript:alert(1)").is_none());
    assert!(printable_url("https://a b").is_none());
    assert!(printable_url("http://").is_none());
}
