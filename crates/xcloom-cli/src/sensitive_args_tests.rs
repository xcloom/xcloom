use super::*;

#[test]
fn sensitive_names_cover_mcp_keys_and_cli_flags() {
    for key in [
        "token",
        "--token",
        "ASC_TOKEN",
        "--room-token",
        "lease_token",
        "secret",
        "--client-secret",
        "password",
        "p12_password",
        "--p12-password-env",
        "passcode",
        "--preview-passcode",
        "key_hex",
        "--host-secret-hex",
        "--master-key-hex",
        "api_key",
        "--api-key",
        "private_key",
        "--signing-private-key",
    ] {
        assert!(is_sensitive_arg_key(key), "{key}");
    }
    for key in [
        "--scheme",
        "platform",
        "--token-file",
        "repo",
        "keychain",
        "--url",
    ] {
        assert!(!is_sensitive_arg_key(key), "{key}");
    }
}

#[test]
fn redaction_hides_sensitive_and_unknown_flag_values_in_both_forms() {
    let known = |f: &str| matches!(f, "url" | "token" | "json" | "token-file");
    let args = |s: &[&str]| s.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    let cases: &[(&[&str], &[&str])] = &[
        (
            &[
                "context",
                "add",
                "c",
                "--url",
                "https://x.test",
                "--token",
                "S3CR3T",
                "--json",
            ],
            &[
                "context",
                "add",
                "c",
                "--url",
                "https://x.test",
                "--token",
                REDACTED,
                "--json",
            ],
        ),
        (
            &["context", "add", "c", "--token=S3CR3T"],
            &["context", "add", "c", "--token=<redacted>"],
        ),
        // A misspelled flag is unknown, so its value may still be the secret.
        (
            &["context", "add", "c", "--tokn", "S3CR3T", "--json"],
            &["context", "add", "c", "--tokn", REDACTED, "--json"],
        ),
        (&["x", "--tokn=S3CR3T"], &["x", "--tokn=<redacted>"]),
        // Known, non-secret flags and everything after `--` stay as typed.
        (
            &["x", "--token-file", "path", "--", "--token", "kept"],
            &["x", "--token-file", "path", "--", "--token", "kept"],
        ),
    ];
    for (input, want) in cases {
        assert_eq!(
            redact_command_args(&args(input), known),
            args(want),
            "{input:?}"
        );
    }
}

#[test]
fn url_userinfo_is_redacted_in_argv() {
    let known = |f: &str| matches!(f, "url" | "remote-cas");
    let args = |s: &[&str]| s.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    assert_eq!(
        redact_command_args(
            &args(&[
                "build",
                "--remote-cas",
                "https://u:pw@cache.example",
                "--url=http://a:b@h",
                "--",
                "http://c:d@e",
            ]),
            known
        ),
        args(&[
            "build",
            "--remote-cas",
            "https://<redacted>@cache.example",
            "--url=http://<redacted>@h",
            "--",
            "http://<redacted>@e",
        ])
    );
}

#[test]
fn argv_passwords_with_free_text_terminators_are_hidden() {
    let known = |f: &str| matches!(f, "url" | "remote-cas");
    for password in ["a]b", "a\"b", "a<b", "a>b"] {
        let argv: Vec<String> = [
            "build".to_string(),
            "--url".to_string(),
            format!("https://ci:{password}@host.example/"),
            format!("--remote-cas=https://ci:{password}@cache.example/cas"),
            "--".to_string(),
            format!("http://ci:{password}@e"),
        ]
        .into();
        let shown = redact_command_args(&argv, known).join(" ");
        assert!(!shown.contains(password), "{password}: {shown}");
        assert_eq!(shown.matches("<redacted>@").count(), 3, "{shown}");
    }
}

#[test]
fn usage_errors_hide_echoed_argv_passwords_whole() {
    for password in ["a]b", "a\"b", "a<b", "a>b"] {
        let url = format!("https://ci:{password}@h/x");
        let inline = format!("--remote-cas=https://ci:{password}@cache.example");
        let argv: Vec<std::ffi::OsString> = ["xcloom", "build", url.as_str(), inline.as_str()]
            .iter()
            .map(Into::into)
            .collect();
        let rendered = format!(
            "error: unexpected argument '{url}' found\nerror: invalid value 'https://ci:{password}@cache.example' for '--remote-cas'\nerror: unexpected argument '{inline}' found"
        );
        let shown = redact_echoed_argv(&rendered, &argv);
        assert!(!shown.contains(password), "{password}: {shown}");
        assert_eq!(shown.matches("<redacted>@").count(), 3, "{shown}");
    }
    // Text without a URL from argv is returned as rendered.
    let argv: Vec<std::ffi::OsString> = ["xcloom", "build", "--platform", "tvos9"]
        .iter()
        .map(Into::into)
        .collect();
    let rendered = "error: invalid value 'tvos9' for '--platform <PLATFORM>'";
    assert_eq!(redact_echoed_argv(rendered, &argv), rendered);
}
