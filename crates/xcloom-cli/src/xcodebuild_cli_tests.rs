use crate::{Cli, Commands};
use clap::Parser;

#[test]
fn xcodebuild_subcommand_parses_verbatim_single_dash_flags_and_xcloom_options() {
    let cli = Cli::try_parse_from([
        "xcloom",
        "xcodebuild",
        "-project",
        "IceCubesApp.xcodeproj",
        "-scheme",
        "IceCubesApp",
        "-destination",
        "generic/platform=iOS Simulator",
        "-quiet",
        "CODE_SIGNING_ALLOWED=NO",
        "build",
    ])
    .expect("parse verbatim xcodebuild args without --");
    let Commands::Xcodebuild(args) = cli.cmd else {
        panic!("expected Commands::Xcodebuild");
    };
    assert!(!args.no_warm_slots);
    assert!(!args.cas);
    assert!(!args.no_cas);
    assert_eq!(
        args.xcodebuild_args,
        vec![
            "-project",
            "IceCubesApp.xcodeproj",
            "-scheme",
            "IceCubesApp",
            "-destination",
            "generic/platform=iOS Simulator",
            "-quiet",
            "CODE_SIGNING_ALLOWED=NO",
            "build",
        ]
    );

    let cli2 = Cli::try_parse_from([
        "xcloom",
        "xcodebuild",
        "--products-to",
        "/tmp/out",
        "--cas",
        "-scheme",
        "App",
        "test",
    ])
    .expect("parse xcloom flags before xcodebuild args");
    let Commands::Xcodebuild(args2) = cli2.cmd else {
        panic!("expected Commands::Xcodebuild");
    };
    assert_eq!(
        args2.products_to.as_deref(),
        Some(std::path::Path::new("/tmp/out"))
    );
    assert!(args2.cas);
    assert!(!args2.no_cas);
    assert_eq!(args2.xcodebuild_args, vec!["-scheme", "App", "test"]);

    let cli_no_cas = Cli::try_parse_from(["xcloom", "xcodebuild", "--no-cas", "build"])
        .expect("parse --no-cas compatibility flag");
    let Commands::Xcodebuild(args_no_cas) = cli_no_cas.cmd else {
        panic!("expected Commands::Xcodebuild");
    };
    assert!(args_no_cas.no_cas);
    assert!(!args_no_cas.cas);

    let cli3 = Cli::try_parse_from(["xcloom", "xcodebuild", "--status", "--json"])
        .expect("parse --status --json");
    assert!(cli3.json);
    let Commands::Xcodebuild(args3) = cli3.cmd else {
        panic!("expected Commands::Xcodebuild");
    };
    assert!(args3.status);
}

#[test]
fn xcodebuild_policy_escalates_untrusted_pr_read_only_and_notices_hosted_http_cas() {
    use super::resolve_xcodebuild_cli_policy;
    use std::collections::HashMap;

    let parse = |argv: &[&str]| {
        let cli = Cli::try_parse_from(argv).expect("parse xcodebuild argv");
        let Commands::Xcodebuild(args) = cli.cmd else {
            panic!("expected Commands::Xcodebuild");
        };
        args
    };
    let env_map = |pairs: &[(&'static str, &str)]| -> HashMap<&'static str, String> {
        pairs.iter().map(|(k, v)| (*k, (*v).to_string())).collect()
    };

    // 1. Default clean env -> trusted, read-write, no hosted CAS notice.
    let base_args = parse(&["xcloom", "xcodebuild", "-scheme", "App", "build"]);
    let p0 = resolve_xcodebuild_cli_policy(&base_args, |_| None);
    assert!(!p0.untrusted_pr);
    assert!(!p0.remote_cas_read_only);
    assert!(!p0.enable_cas);
    assert_eq!(p0.hosted_cas_notice, None);

    // 2. XCLOOM_UNTRUSTED_PR truthy values escalate both untrusted_pr and remote_cas_read_only.
    for truthy in ["1", "true", "TRUE", " yes ", "on"] {
        let env = env_map(&[("XCLOOM_UNTRUSTED_PR", truthy)]);
        let p = resolve_xcodebuild_cli_policy(&base_args, |k| env.get(k).cloned());
        assert!(p.untrusted_pr, "expected escalation for {truthy:?}");
        assert!(
            p.remote_cas_read_only,
            "untrusted_pr must force remote_cas_read_only for {truthy:?}"
        );
    }

    // 3. Env can NEVER disable explicit `--untrusted-pr` CLI flag.
    let cli_untrusted = parse(&[
        "xcloom",
        "xcodebuild",
        "--untrusted-pr",
        "-scheme",
        "App",
        "build",
    ]);
    for falsy in ["0", "false", "no", "off", ""] {
        let env = env_map(&[("XCLOOM_UNTRUSTED_PR", falsy)]);
        let p = resolve_xcodebuild_cli_policy(&cli_untrusted, |k| env.get(k).cloned());
        assert!(
            p.untrusted_pr,
            "XCLOOM_UNTRUSTED_PR={falsy:?} must never weaken --untrusted-pr"
        );
        assert!(p.remote_cas_read_only);
    }

    // 4. XCLOOM_REMOTE_CAS_READ_ONLY=1 propagates without forcing untrusted_pr.
    let ro_env = env_map(&[("XCLOOM_REMOTE_CAS_READ_ONLY", "1")]);
    let p_ro = resolve_xcodebuild_cli_policy(&base_args, |k| ro_env.get(k).cloned());
    assert!(!p_ro.untrusted_pr);
    assert!(p_ro.remote_cas_read_only);

    // 5. http:// and https:// XCLOOM_REMOTE_CAS_URL emit clear Direct-CAS notice recommending
    //    `xcloom build --local --engine auto` (redacting userinfo/query), whereas s3:// and
    //    query-only `-version` do not.
    for url in [
        "https://cloud.xcloom.dev/v1/direct-cas?token=secret",
        "http://user:pass@127.0.0.1:1924/cas",
    ] {
        let env = env_map(&[("XCLOOM_REMOTE_CAS_URL", url)]);
        let p = resolve_xcodebuild_cli_policy(&base_args, |k| env.get(k).cloned());
        let note = p
            .hosted_cas_notice
            .as_deref()
            .expect("expected hosted Direct-CAS notice");
        assert!(
            note.contains("hosted control-plane Direct-CAS")
                && note.contains("xcloom xcodebuild")
                && note.contains("xcloom build --local --engine auto"),
            "unexpected notice for {url}: {note}"
        );
        assert!(
            !note.contains("secret") && !note.contains("pass"),
            "notice must redact query/userinfo: {note}"
        );
        assert!(!p.enable_cas);
    }

    let s3_env = env_map(&[("XCLOOM_REMOTE_CAS_URL", "s3://bucket/prefix")]);
    let p_s3 = resolve_xcodebuild_cli_policy(&base_args, |k| s3_env.get(k).cloned());
    assert!(p_s3.enable_cas);
    assert_eq!(p_s3.hosted_cas_notice, None);

    let query_args = parse(&["xcloom", "xcodebuild", "-version"]);
    let https_env = env_map(&[("XCLOOM_REMOTE_CAS_URL", "https://cloud.xcloom.dev")]);
    let p_q = resolve_xcodebuild_cli_policy(&query_args, |k| https_env.get(k).cloned());
    assert_eq!(p_q.hosted_cas_notice, None);
}
