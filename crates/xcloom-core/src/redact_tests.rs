use super::*;

#[test]
fn url_userinfo_is_redacted_and_plain_text_is_borrowed() {
    let cases = [
        (
            "https://ci:hunter2@cache.example/v1/direct-cas",
            "https://<redacted>@cache.example/v1/direct-cas",
        ),
        ("http://tok@127.0.0.1:9", "http://<redacted>@127.0.0.1:9"),
        // The last `@` ends the userinfo; a password may contain `@`.
        ("https://u:p@ss@host:443/x?a=b", "https://<redacted>@host:443/x?a=b"),
        (
            "GET http://u:pw@h/v1/m: error sending request for url (http://u:pw@h/v1/m)",
            "GET http://<redacted>@h/v1/m: error sending request for url (http://<redacted>@h/v1/m)",
        ),
        (
            "remote 'https://x-access-token:ghs_abc@github.com/o/r.git' and s3://k:s@bucket",
            "remote 'https://<redacted>@github.com/o/r.git' and s3://<redacted>@bucket",
        ),
        // RFC 3986 sub-delims are legal in userinfo and must not cut the password short.
        (
            "https://ci:p,ss@cache.example/v1",
            "https://<redacted>@cache.example/v1",
        ),
        (
            "https://ci:pa)ss@cache.example/v1",
            "https://<redacted>@cache.example/v1",
        ),
        (
            "https://ci:it's@cache.example/v1",
            "https://<redacted>@cache.example/v1",
        ),
    ];
    for (input, want) in cases {
        assert_eq!(redact_url_userinfo(input), want, "{input}");
    }
    // Nothing to hide: the text comes back borrowed and unchanged.
    for plain in [
        "https://cloud.xcloom.dev/settings/tokens",
        "mail me at dev@example.com",
        "path/to/@scope/pkg",
        "https://host/path/@user",
    ] {
        assert!(
            matches!(redact_url_userinfo(plain), Cow::Borrowed(s) if s == plain),
            "{plain}"
        );
    }
}

#[test]
fn url_arg_hides_passwords_that_end_a_url_in_free_text() {
    // `]`, `"`, `<`, `>` and whitespace end a URL inside a sentence, so the free-text scanner
    // leaves the tail of such a password visible. In one argv value the whole authority is known.
    for password in ["a]b", "a\"b", "a<b", "a>b", "a b", "p,w)'d", "s@cret"] {
        for url in [
            format!("https://ci:{password}@cache.example/v1?x=1"),
            format!("https://ci:{password}@cache.example"),
            format!("--remote-cas=s3://ci:{password}@bucket#frag"),
        ] {
            let got = redact_url_arg(&url);
            assert!(!got.contains(password), "{url} -> {got}");
            assert!(got.contains("<redacted>@"), "{url} -> {got}");
        }
    }
    let cases = [
        (
            "https://ci:a]b@cache.example/v1",
            "https://<redacted>@cache.example/v1",
        ),
        ("--url=http://u:a>b@h:9", "--url=http://<redacted>@h:9"),
        // A later URL in the same argument still goes through the free-text scanner.
        (
            "https://h/p?next=https://u:pw@other/x",
            "https://h/p?next=https://<redacted>@other/x",
        ),
    ];
    for (input, want) in cases {
        assert_eq!(redact_url_arg(input), want, "{input}");
    }
    // The free-text scanner cannot do this; pin the difference so the two stay separate tools.
    assert!(redact_url_userinfo("https://ci:a]b@cache.example/v1").contains("b@cache"));
    for plain in [
        "plain",
        "https://cloud.xcloom.dev/settings/tokens",
        "https://host/path/@user",
        "user@host:repo.git",
    ] {
        assert!(
            matches!(redact_url_arg(plain), Cow::Borrowed(s) if s == plain),
            "{plain}"
        );
    }
}

#[test]
fn url_query_fragment_and_jwt_redaction_cover_credentials_and_fragments() {
    assert_eq!(
        redact_url_query_and_fragment("https://ci:hunter2@h.example/upload?sig=secret#frag"),
        "https://<redacted>@h.example/upload?<redacted>"
    );
    assert_eq!(
        redact_url_query_and_fragment("https://h.example/upload"),
        "https://h.example/upload"
    );
    assert_eq!(
        redact_url_query_values(
            "failed with sig=supersecretval and short=abc",
            "https://h.example/dl?sig=supersecretval&short=abc#ignored"
        ),
        "failed with sig=<redacted> and short=abc"
    );
    assert_eq!(
        redact_jwt_tokens("Authorization: Bearer eyJabc.def.ghi ok", ""),
        "Authorization: Bearer <redacted-jwt> ok"
    );
}
