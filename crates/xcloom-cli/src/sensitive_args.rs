//! Which arguments may carry credentials, and how a command line is echoed back without them.
//! One rule for every place that repeats user input: MCP argument errors (`mcp_server/args.rs`),
//! the `--json` `next_command` / "you typed" lines built from argv (`usage_hints.rs`), and error
//! messages, whose URLs lose their `user:password@` part ([`redact_url_userinfo`]). An argv value
//! is known to be one argument, so its URL goes through [`redact_url_arg`], which also hides
//! passwords containing characters that end a URL in free text.

pub(crate) use xcloom_core::redact::REDACTED;

/// True for an argument name that may carry a credential: `token`, `api_key`, `private_key`,
/// `key_hex`, any name containing `password`, `passcode` or `secret`, and the `_token`,
/// `_key_hex`, `_api_key`, `_private_key` suffixes. Accepts MCP keys (`p12_password`) and CLI
/// flags (`--p12-password`): leading dashes are dropped, `-` reads as `_`, and case is ignored.
pub(crate) fn is_sensitive_arg_key(key: &str) -> bool {
    let key = key
        .trim_start_matches('-')
        .to_ascii_lowercase()
        .replace('-', "_");
    matches!(
        key.as_str(),
        "token" | "api_key" | "private_key" | "key_hex"
    ) || ["password", "passcode", "secret"]
        .iter()
        .any(|word| key.contains(word))
        || ["_token", "_key_hex", "_api_key", "_private_key"]
            .iter()
            .any(|suffix| key.ends_with(suffix))
}

/// `args` (a command line without the program name) with every value that may be a secret
/// replaced by [`REDACTED`]: the value of a sensitive flag (`--token X`, `--token=X`), and the
/// value of a long flag that `is_known_flag` does not recognise, because a misspelled
/// `--tokn X` is still a token. Arguments after `--` are kept as typed.
pub(crate) fn redact_command_args(
    args: &[String],
    is_known_flag: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            out.push(arg.clone());
            out.extend(iter.by_ref().map(|a| redact_url_arg(a).into_owned()));
            break;
        }
        let Some(flag) = arg.strip_prefix("--").filter(|f| !f.is_empty()) else {
            out.push(redact_url_arg(arg).into_owned());
            continue;
        };
        let (name, inline) = match flag.split_once('=') {
            Some((name, _)) => (name, true),
            None => (flag, false),
        };
        let hide = is_sensitive_arg_key(name) || !is_known_flag(name);
        if !hide {
            // `--url=https://u:p@host`; a separate value is redacted as a plain argument.
            out.push(redact_url_arg(arg).into_owned());
        } else if inline {
            out.push(format!("--{name}={REDACTED}"));
        } else {
            out.push(arg.clone());
            if iter.peek().is_some_and(|next| !next.starts_with('-')) {
                iter.next();
                out.push(REDACTED.to_string());
            }
        }
    }
    out
}

pub(crate) use xcloom_core::redact::{redact_url_arg, redact_url_userinfo};

/// `text` (a rendered usage error) without the credentials of any URL it echoes from `argv`.
/// Each argument, and the value of a `--flag=value` argument, is redacted as one argument
/// ([`redact_url_arg`]) and its echo in `text` replaced, so a password containing `]`, `"`, `<`
/// or `>` is hidden whole; [`redact_url_userinfo`] then covers URLs the error words itself.
pub(crate) fn redact_echoed_argv(text: &str, argv: &[std::ffi::OsString]) -> String {
    let mut out = text.to_string();
    for arg in argv.iter().skip(1) {
        let arg = arg.to_string_lossy();
        let value = arg.split_once('=').map(|(_, v)| v);
        for raw in std::iter::once(arg.as_ref()).chain(value) {
            if let std::borrow::Cow::Owned(clean) = redact_url_arg(raw) {
                out = out.replace(raw, &clean);
            }
        }
    }
    redact_url_userinfo(&out).into_owned()
}

#[cfg(test)]
#[path = "sensitive_args_tests.rs"]
mod tests;
