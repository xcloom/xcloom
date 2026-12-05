//! When the CLI may write ANSI color and OSC-8 hyperlinks, and how it writes them.
//!
//! Styling is decided per output stream: a stream that is not a terminal, `NO_COLOR` (any value),
//! or `TERM=dumb` gets plain text. Hyperlinks are also off under `CI`, where log viewers show the
//! escape bytes instead of a link.

use std::io::IsTerminal;

/// The facts that decide styling for one stream. Kept apart from the process environment so
/// tests can pass them explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TermEnv {
    pub(crate) is_tty: bool,
    pub(crate) no_color: bool,
    pub(crate) dumb: bool,
    pub(crate) ci: bool,
}

impl TermEnv {
    pub(crate) fn stdout() -> Self {
        Self::from_process(std::io::stdout().is_terminal())
    }

    pub(crate) fn stderr() -> Self {
        Self::from_process(std::io::stderr().is_terminal())
    }

    fn from_process(is_tty: bool) -> Self {
        Self {
            is_tty,
            no_color: std::env::var_os("NO_COLOR").is_some(),
            dumb: std::env::var("TERM").ok().as_deref() == Some("dumb"),
            ci: std::env::var("CI").ok().is_some_and(|v| {
                let v = v.trim();
                !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
            }),
        }
    }

    /// ANSI color is allowed on this stream.
    pub(crate) fn color(self) -> bool {
        self.is_tty && !self.no_color && !self.dumb
    }

    /// OSC-8 hyperlinks are allowed on this stream.
    pub(crate) fn hyperlinks(self) -> bool {
        self.color() && !self.ci
    }
}

/// Columns available on stdout: `COLUMNS` when set to a positive number, else the terminal's
/// width when stdout is a terminal, else `None` (a pipe or file, where layouts stay fixed).
pub(crate) fn stdout_columns() -> Option<usize> {
    columns_from(std::env::var("COLUMNS").ok().as_deref(), || {
        if !std::io::stdout().is_terminal() {
            return None;
        }
        // SAFETY: TIOCGWINSZ only writes a `winsize` into the zeroed struct we pass.
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
        (rc == 0 && ws.ws_col > 0).then_some(usize::from(ws.ws_col))
    })
}

fn columns_from(env: Option<&str>, tty: impl FnOnce() -> Option<usize>) -> Option<usize> {
    match env.map(str::trim).and_then(|v| v.parse::<usize>().ok()) {
        Some(n) if n > 0 => Some(n),
        _ => tty(),
    }
}

/// `text` wrapped in the SGR `code` when `enabled`, else `text` unchanged.
pub(crate) fn paint(text: &str, code: &str, enabled: bool) -> String {
    if enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// A URL safe to print and to put inside an OSC-8 sequence: `http(s)://`, no whitespace or
/// control bytes (a server-supplied value must not be able to inject escape sequences).
pub(crate) fn printable_url(raw: &str) -> Option<&str> {
    let url = raw.trim();
    let scheme_ok = url.starts_with("https://") || url.starts_with("http://");
    let bytes_ok = url.bytes().all(|b| b > b' ' && b != 0x7f);
    (scheme_ok && bytes_ok && url.len() > "http://".len()).then_some(url)
}

/// `url` as a clickable OSC-8 link when the stream allows it, else the plain URL.
pub(crate) fn hyperlink(url: &str, env: TermEnv) -> String {
    if env.hyperlinks() {
        format!("\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\")
    } else {
        url.to_string()
    }
}

/// A status line redrawn in place (`\r` + erase line) may be written to this stream: it is a
/// terminal that understands the erase sequence (not `TERM=dumb`) and the command is not writing
/// machine-readable output. `NO_COLOR` does not turn it off; the line carries no color.
pub(crate) fn live_status_allowed(env: TermEnv, json: bool) -> bool {
    env.is_tty && !env.dumb && !json
}

/// Moves to column 0 and erases the line; written before each frame and once at the end.
pub(crate) const LIVE_LINE_CLEAR: &str = "\r\x1b[2K";

/// One frame of a live status line: erase, then `text` cut to fit `columns - 1` characters so
/// the terminal never wraps it (a wrapped line cannot be erased with `\r`). The cursor is left at
/// column 0, so a message another part of the program prints meanwhile starts on a clean line
/// instead of after the status text.
pub(crate) fn live_line_frame(text: &str, columns: usize) -> String {
    let max = columns.saturating_sub(1).max(1);
    let shown: String = text.chars().take(max).collect();
    format!("{LIVE_LINE_CLEAR}{shown}\r")
}

/// Width of the terminal on stderr, when it is one.
pub(crate) fn stderr_columns() -> Option<usize> {
    // SAFETY: TIOCGWINSZ fills the zeroed `winsize` and touches nothing else; a failure leaves it
    // zeroed, which reads as unknown.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut ws) };
    (rc == 0 && ws.ws_col > 0).then_some(usize::from(ws.ws_col))
}

/// `✓` / `✗` status mark, green or red when the stream allows color. The glyph itself is plain
/// UTF-8 and stays in pipes and under `NO_COLOR`.
pub(crate) fn status_mark(ok: bool, env: TermEnv) -> String {
    if ok {
        paint("✓", "32", env.color())
    } else {
        paint("✗", "31", env.color())
    }
}

/// `path` with the home directory prefix written as `~`.
pub(crate) fn tilde_path(path: &str, home: Option<&std::path::Path>) -> String {
    let Some(home) = home else {
        return path.to_string();
    };
    // Paths reach here both as given (`$HOME/...`) and canonicalized (a symlinked HOME, or a
    // `/var` -> `/private/var` home), so either spelling of HOME counts.
    let canonical = std::fs::canonicalize(home).ok();
    [Some(home), canonical.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|h| h.to_str())
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| !h.is_empty())
        .find_map(|h| match path.strip_prefix(h) {
            Some("") => Some("~".to_string()),
            Some(rest) if rest.starts_with('/') => Some(format!("~{rest}")),
            _ => None,
        })
        .unwrap_or_else(|| path.to_string())
}

#[cfg(test)]
mod tests {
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
}
