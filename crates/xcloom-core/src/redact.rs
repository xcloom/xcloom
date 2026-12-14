//! Credentials removed from text a user or a log will see.

use std::borrow::Cow;

/// Placeholder written instead of a secret value.
pub const REDACTED: &str = "<redacted>";

/// `text` with the `user:password@` (or `token@`) part of every URL replaced by [`REDACTED`]:
/// `https://ci:hunter2@cache.example/v1` becomes `https://<redacted>@cache.example/v1`. Used on
/// echoed arguments and error messages, so a mistyped `--url` or `--remote-cas` with credentials
/// in it never shows the password in a terminal, a log or a `--json` document.
pub fn redact_url_userinfo(text: &str) -> Cow<'_, str> {
    if !text.contains("://") || !text.contains('@') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        // The authority ends at the path, query or fragment, or where the URL ends in the text
        // (a quote, bracket or whitespace). `'`, `)` and `,` are legal in RFC 3986 userinfo
        // (sub-delims), so they do not end it: a password such as `p,ss` or `it's` is hidden
        // whole. Unencoded `/`, `?` and `#`, which RFC 3986 does not allow in userinfo, still end
        // the authority, so a password that contains them is only partly hidden.
        let end = tail
            .find(|c: char| {
                matches!(c, '/' | '?' | '#' | '"' | '`' | '<' | '>' | ']') || c.is_whitespace()
            })
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        match authority.rfind('@') {
            Some(at) if at > 0 => {
                out.push_str(REDACTED);
                out.push_str(&authority[at..]);
            }
            _ => out.push_str(authority),
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    if out == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(out)
    }
}

/// One command-line argument (a `--url` value, or a whole `--remote-cas=https://…` word) with the
/// userinfo of its first URL replaced by [`REDACTED`]. Because the argument is known to hold a
/// URL, the userinfo is everything after `://` up to the last `@` before the first `/`, `?` or
/// `#`, so a password containing `]`, `"`, `<`, `>` or whitespace, which end a URL in free text
/// ([`redact_url_userinfo`]), is still hidden whole. Any later URLs in the same argument go
/// through the free-text scanner.
pub fn redact_url_arg(arg: &str) -> Cow<'_, str> {
    let Some(i) = arg.find("://") else {
        return Cow::Borrowed(arg);
    };
    let (head, tail) = arg.split_at(i + 3);
    let end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let (authority, rest) = tail.split_at(end);
    let rest_clean = redact_url_userinfo(rest);
    match authority.rfind('@') {
        Some(at) if at > 0 => {
            Cow::Owned(format!("{head}{REDACTED}{}{rest_clean}", &authority[at..]))
        }
        _ => match rest_clean {
            Cow::Borrowed(_) => Cow::Borrowed(arg),
            Cow::Owned(r) => Cow::Owned(format!("{head}{authority}{r}")),
        },
    }
}

/// Remove a URL's userinfo credentials (via [`redact_url_userinfo`]) as well as its query string
/// and fragment, which commonly carry presigned storage credentials (`X-Amz-Signature`, etc.).
pub fn redact_url_query_and_fragment(url: &str) -> String {
    let clean = redact_url_userinfo(url);
    match clean.find(['?', '#']) {
        Some(i) => format!("{}?{REDACTED}", &clean[..i]),
        None => clean.into_owned(),
    }
}

/// Replace every query parameter value of `url` (8+ chars, ignoring any `#fragment`) that
/// appears in `text` with [`REDACTED`].
pub fn redact_url_query_values(text: &str, url: &str) -> String {
    let mut out = text.to_string();
    if let Some((_, query_and_frag)) = url.split_once('?') {
        let q = query_and_frag.split('#').next().unwrap_or(query_and_frag);
        for kv in q.split('&') {
            if let Some((_, v)) = kv.split_once('=')
                && v.len() >= 8
            {
                out = out.replace(v, REDACTED);
            }
        }
    }
    out
}

/// Redact the given bearer token `jwt` and any JWT-shaped sequence (`eyJ...x.y.z`) in `text`.
pub fn redact_jwt_tokens(text: &str, jwt: &str) -> String {
    let mut s = if jwt.is_empty() {
        text.to_string()
    } else {
        text.replace(jwt, "<redacted-jwt>")
    };
    let mut out = String::with_capacity(s.len());
    while let Some(pos) = s.find("eyJ") {
        let tail = &s[pos..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
            .unwrap_or(tail.len());
        let token = &tail[..end];
        out.push_str(&s[..pos]);
        if token.matches('.').count() >= 2 {
            out.push_str("<redacted-jwt>");
        } else {
            out.push_str(token);
        }
        s = tail[end..].to_string();
    }
    out.push_str(&s);
    out
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
