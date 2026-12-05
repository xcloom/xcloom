//! End-to-end developer-experience contract tests that drive the real `xcloom` binary.
//!
//! Every command runs with a cleared environment, a throwaway `HOME`, and a `PATH` whose
//! first entry is a sandbox `bin/` holding fake `xcodebuild` / `xcodegen` scripts, so no test
//! can reach a real cluster, App Store Connect credentials, or the developer's Xcode setup.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Sandbox {
    _td: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let td = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(td.path()).unwrap();
        let home = root.join("home");
        let bin = root.join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();
        Sandbox {
            _td: td,
            root,
            home,
            bin,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        let p = self.root.join(name);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Installs an executable shell script named `name` into the sandbox `bin/`.
    fn fake_tool(&self, name: &str, body: &str) {
        let p = self.bin.join(name);
        xcloom_test_support::write_cached_stub_script(&p, &format!("#!/bin/sh\n{body}\n"));
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xcloom"))
            .args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .env("TMPDIR", self.root.join("tmp"))
            // No telemetry from tests, and no first-run notice ahead of the output under test.
            .env("DO_NOT_TRACK", "1")
            .output()
            .unwrap()
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn json_stdout(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not a single JSON document ({e}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            stdout(o),
            stderr(o)
        )
    })
}

/// Minimal `project.pbxproj`: project detection skips an `.xcodeproj` without one (it reports
/// an incomplete project and the generator to run), so every fixture project needs it.
fn write_pbxproj(project_dir: &Path) {
    fs::create_dir_all(project_dir).unwrap();
    fs::write(project_dir.join("project.pbxproj"), "// !$*UTF8*$!\n{\n}\n").unwrap();
}

fn write_shared_scheme(project_dir: &Path, scheme: &str) {
    write_pbxproj(project_dir);
    let d = project_dir.join("xcshareddata").join("xcschemes");
    fs::create_dir_all(&d).unwrap();
    fs::write(
        d.join(format!("{scheme}.xcscheme")),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Scheme version=\"1.7\"></Scheme>\n",
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// --json and error reporting
// ---------------------------------------------------------------------------

#[test]
fn status_error_has_a_single_prefix() {
    let sb = Sandbox::new();
    let out = sb.run(&["status"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.starts_with("xcloom: "), "{err}");
    assert!(!err.contains("xcloom: xcloom:"), "duplicated prefix: {err}");
    // Logged out: the cloud login advice, not the self-hosted `--url ... --token ...` form.
    assert_eq!(
        err.trim().lines().last(),
        Some("xcloom: XCLOOM-CLOUD-LOGIN-REQUIRED: not logged in (run `xcloom login`)"),
        "{err}"
    );
}

#[test]
fn unknown_platform_is_a_usage_error_before_any_build_work() {
    let sb = Sandbox::new();
    let app = sb.dir("app");
    fs::write(app.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
    let repo = app.to_str().unwrap();
    let out = sb.run(&["build", "--repo", repo, "--platform", "banana", "--dry-run"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("invalid value 'banana' for '--platform <PLATFORM>'"),
        "{err}"
    );
    assert!(
        err.contains("[possible values: ios, ios-simulator, macos, visionos, tvos, watchos]"),
        "{err}"
    );

    let out = sb.run(&[
        "build",
        "--repo",
        repo,
        "--platform",
        "ios-simualtor",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let v = json_stdout(&out);
    assert_eq!(v["error"]["code"], "usage_error");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("a similar value exists: 'ios-simulator'"),
        "{msg}"
    );

    // Aliases still work and the plan names the canonical platform.
    let out = sb.run(&[
        "build",
        "--repo",
        repo,
        "--platform",
        "sim",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(json_stdout(&out)["platform"], "ios-simulator");

    // `.xcloom.json` `platform` is checked when the file is loaded.
    fs::write(app.join(".xcloom.json"), r#"{"platform": "andriod"}"#).unwrap();
    let out = sb.run(&["build", "--repo", repo, "--dry-run"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(
        err.contains(".xcloom.json") && err.contains("unknown platform 'andriod'"),
        "{err}"
    );
}

#[test]
fn xcodebuild_flags_get_the_exact_xcloom_command() {
    let sb = Sandbox::new();
    let out = sb.run(&["build", "-scheme", "BenchShowcase"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(
        err.contains("  you typed: xcloom build -scheme BenchShowcase\n")
            && err.contains("  use:       xcloom build --scheme BenchShowcase\n"),
        "{err}"
    );
    let out = sb.run(&["build", "--project", "App.xcodeproj"]);
    let err = stderr(&out);
    assert!(
        err.contains("  use:       xcloom build --repo .\n"),
        "{err}"
    );
    assert!(
        !err.contains("--profile"),
        "clap's unrelated tip leaked: {err}"
    );

    let out = sb.run(&["build", "--workspace", "ios/App.xcworkspace", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let v = json_stdout(&out);
    assert_eq!(v["error"]["code"], "usage_error");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.ends_with("use: xcloom build --repo ios --json"),
        "{msg}"
    );
}

#[test]
fn json_without_a_command_lists_no_internal_commands() {
    let sb = Sandbox::new();
    let out = sb.run(&["--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        json_stdout(&out),
        serde_json::json!({
            "ok": false,
            "error": {
                "code": "usage_error",
                "message": "no command given; run `xcloom --help` to list the commands",
                "exit_code": 2
            }
        })
    );
}

#[test]
fn build_in_an_empty_directory_gives_one_short_next_step() {
    let sb = Sandbox::new();
    let empty = sb.dir("empty");
    let out = sb.run(&["build", "--local", "--repo", empty.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    let want = format!(
        "xcloom: no Xcode project, workspace, Package.swift or project.yml in {}\n  \
         run it from your app folder, or: xcloom build --repo path/to/App\n",
        empty.display()
    );
    assert!(err.ends_with(&want), "{err}");
    assert!(!err.contains("Hint:") && !err.contains("init"), "{err}");
}

#[test]
fn json_errors_are_structured_with_stable_code_and_exit_code() {
    let sb = Sandbox::new();
    for args in [
        &["status", "--json"][..],
        &["--json", "status"][..],
        &[
            "pack-ipa",
            "/nonexistent/App.xcarchive",
            "/nonexistent/out.ipa",
            "--json",
        ][..],
    ] {
        let out = sb.run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
        let v = json_stdout(&out);
        assert_eq!(v["ok"], Value::Bool(false), "{args:?}: {v}");
        let code = if args.contains(&"status") {
            "XCLOOM-CLOUD-LOGIN-REQUIRED"
        } else {
            "runtime_error"
        };
        assert_eq!(v["error"]["code"], code, "{args:?}: {v}");
        assert_eq!(v["error"]["exit_code"], 1, "{args:?}: {v}");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(
            !msg.is_empty() && !msg.starts_with("xcloom:"),
            "{args:?}: {msg}"
        );
    }

    // Usage errors are structured too, with exit code 2.
    let out = sb.run(&["build", "--json", "--no-such-flag"]);
    assert_eq!(out.status.code(), Some(2));
    let v = json_stdout(&out);
    assert_eq!(v["error"]["code"], "usage_error");
    assert_eq!(v["error"]["exit_code"], 2);
}

#[test]
fn login_reports_saved_path_as_json() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "login",
        "--url",
        "http://127.0.0.1:9",
        "--token",
        "t0k",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json_stdout(&out);
    let saved = v["config_path"].as_str().unwrap();
    assert!(saved.starts_with(sb.home.to_str().unwrap()), "{saved}");
    assert_eq!(v["url"], "http://127.0.0.1:9");
    assert!(
        !stdout(&out).contains("t0k"),
        "tokens must never be echoed back"
    );
}

#[test]
fn sign_adhoc_conflicts_with_certificate_material() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "sign",
        "/nonexistent/App.app",
        "--adhoc",
        "--cert",
        "/nonexistent/c.pem",
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("--adhoc"), "{}", stderr(&out));
}

// ---------------------------------------------------------------------------
// build / archive / testflight argument split
// ---------------------------------------------------------------------------

#[test]
fn build_and_archive_reject_flags_that_only_apply_to_testflight_or_signing() {
    let sb = Sandbox::new();
    let rejected: &[(&str, &[&str])] = &[
        ("build", &["--changelog", "x"]),
        ("build", &["--groups", "a"]),
        ("build", &["--wait"]),
        ("build", &["--skip-preflight"]),
        ("build", &["--archive-out", "App.xcarchive"]),
        ("build", &["--xcode-archive"]),
        ("archive", &["--changelog", "x"]),
        ("archive", &["--groups", "a"]),
        ("archive", &["--wait"]),
        ("archive", &["--skip-preflight"]),
    ];
    for (sub, extra) in rejected {
        let mut args = vec![*sub, "--scan-only"];
        args.extend_from_slice(extra);
        let out = sb.run(&args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} should be a usage error: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("unexpected argument"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

// ---------------------------------------------------------------------------
// --dry-run
// ---------------------------------------------------------------------------

fn dry_run_repo(sb: &Sandbox) -> PathBuf {
    let repo = sb.dir("dry");
    let proj = repo.join("Dry.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    write_shared_scheme(&proj, "DryApp");
    // Any xcodebuild invocation would leave this marker behind.
    sb.fake_tool(
        "xcodebuild",
        &format!(
            "touch '{}'\nexit 1",
            sb.root.join("xcodebuild-ran").display()
        ),
    );
    repo
}

#[test]
fn build_local_dry_run_prints_plan_and_builds_nothing() {
    let sb = Sandbox::new();
    let repo = dry_run_repo(&sb);
    let out = sb.run(&[
        "build",
        "--repo",
        repo.to_str().unwrap(),
        "--local",
        "--dry-run",
        "--json",
    ]);
    assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["status"], "dry_run", "{v}");
    assert_eq!(v["mode"], "build");
    assert_eq!(v["scheme"], "DryApp");
    assert_eq!(v["project"], "Dry.xcodeproj");
    assert!(!v["steps"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["external_changes"], Value::Array(vec![]), "{v}");
    assert!(
        !sb.root.join("xcodebuild-ran").exists(),
        "dry-run must not invoke xcodebuild"
    );
    assert!(!repo.join("build").exists() && !repo.join(".xcloom").exists());
}

#[test]
fn dry_run_never_prints_the_password_in_a_url() {
    let sb = Sandbox::new();
    let repo = dry_run_repo(&sb);
    let repo = repo.to_str().unwrap();
    // Each password has a character that cuts a URL short in free text or is a legal sub-delim.
    for secret in [
        "s3cr'et3",
        "p%2Cw)d-et4",
        "pw]et5",
        "pw\"et6",
        "pw>et7",
        "pw<et8",
    ] {
        let url = format!("https://ci:{secret}@example.invalid/");
        for json in [false, true] {
            let mut args = vec!["build", "--repo", repo, "--url", url.as_str(), "--dry-run"];
            if json {
                args.push("--json");
            }
            let out = sb.run(&args);
            let all = format!("{}{}", stdout(&out), stderr(&out));
            assert!(out.status.success(), "{all}");
            // The tail of each password is a unique marker that survives JSON escaping.
            let marker = &secret[secret.len() - 3..];
            assert!(!all.contains(marker), "{secret} leaked:\n{all}");
            assert!(all.contains("<redacted>@example.invalid"), "{all}");
        }
    }
}

#[test]
fn usage_errors_never_echo_the_password_in_a_url() {
    let sb = Sandbox::new();
    // clap echoes the extra positional or the invalid value; `]` and `>` end a URL in free text.
    let cases: [(&[&str], &str); 4] = [
        (&["build", "https://ci:a]b@h/x"], "a]b"),
        (&["build", "https://ci:a]b@h/x", "--json"], "a]b"),
        (&["build", "--platform", "https://ci:a>b@h"], "a>b"),
        (
            &["build", "--platform", "https://ci:a>b@h", "--json"],
            "a>b",
        ),
    ];
    for (args, secret) in cases {
        let out = sb.run(args);
        let all = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(out.status.code(), Some(2), "{args:?}: {all}");
        assert!(!all.contains(secret), "{args:?} leaked:\n{all}");
        assert!(all.contains("<redacted>@h"), "{args:?}: {all}");
    }
}

#[test]
fn testflight_dry_run_lists_upload_and_unskippable_gate_without_doing_them() {
    let sb = Sandbox::new();
    let repo = dry_run_repo(&sb);
    let plan = |extra: &[&str]| {
        let mut argv = vec![
            "testflight",
            "--repo",
            repo.to_str().unwrap(),
            "--local",
            "--dry-run",
            "--skip-preflight",
            "--groups",
            "QA",
            "--json",
        ];
        argv.extend_from_slice(extra);
        let out = sb.run(&argv);
        assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
        let v = json_stdout(&out);
        assert_eq!(v["status"], "dry_run");
        let steps = v["steps"].to_string();
        assert!(
            steps.contains("2.5.2"),
            "gate must be listed even with --skip-preflight: {steps}"
        );
        v
    };
    // Without --allow-asc-writes the real run stops before the upload, so the plan marks the
    // stop and promises no App Store Connect change.
    let blocked = plan(&[]);
    assert!(blocked["stops_at_step"].is_u64(), "{blocked}");
    assert!(blocked["steps"].to_string().contains("STOP:"), "{blocked}");
    assert_eq!(
        blocked["external_changes"],
        Value::Array(vec![]),
        "{blocked}"
    );
    // With it, the upload and the group assignment are the external changes.
    let allowed = plan(&["--allow-asc-writes"]);
    assert!(allowed["stops_at_step"].is_null(), "{allowed}");
    let ext = allowed["external_changes"].to_string();
    assert!(
        ext.contains("App Store Connect") && ext.contains("QA"),
        "{ext}"
    );
    assert!(!sb.root.join("xcodebuild-ran").exists());
}

#[test]
fn record_dry_run_prints_payload_without_contacting_a_server() {
    let sb = Sandbox::new();
    let repo = sb.dir("rec");
    let out = sb.run(&[
        "record",
        "--repo",
        repo.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["status"], "dry_run");
    assert_eq!(v["payload"]["mode"], "testflight");
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

#[test]
fn init_in_empty_dir_fails_and_explains_what_it_looked_for() {
    let sb = Sandbox::new();
    let repo = sb.dir("Empty");
    let out = sb.run(&["init", "--repo", repo.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let err = stderr(&out);
    for needle in [
        ".xcworkspace",
        ".xcodeproj",
        "Package.swift",
        "project.yml",
        "Project.swift",
    ] {
        assert!(err.contains(needle), "missing `{needle}` in: {err}");
    }
    assert!(!repo.join(".xcloom.json").exists());

    let out = sb.run(&["init", "--repo", repo.to_str().unwrap(), "--json"]);
    assert_eq!(json_stdout(&out)["error"]["code"], "project_not_found");
}

#[test]
fn init_refuses_to_guess_a_scheme_for_an_unreadable_project() {
    let sb = Sandbox::new();
    let repo = sb.dir("Fake");
    // A project file with no targets, so neither `xcodebuild -list` nor the pbxproj fallback
    // names a scheme.
    write_pbxproj(&repo.join("Fake.xcodeproj"));
    sb.fake_tool(
        "xcodebuild",
        "echo 'xcodebuild: error: unreadable project' >&2\nexit 66",
    );
    let out = sb.run(&["init", "--repo", repo.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let v = json_stdout(&out);
    assert_eq!(v["error"]["code"], "scheme_not_detected", "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("--scheme"),
        "{v}"
    );
    assert!(!repo.join(".xcloom.json").exists());
}

#[test]
fn init_detects_shared_scheme_and_reports_where_it_came_from() {
    let sb = Sandbox::new();
    let repo = sb.dir("Shop");
    write_shared_scheme(&repo.join("Shop.xcodeproj"), "ShopApp");
    let out = sb.run(&["init", "--repo", repo.to_str().unwrap(), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["scheme"], "ShopApp");
    assert_eq!(v["scheme_source"], "shared_scheme_file");
    assert_eq!(v["scheme_guessed"], false);
    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".xcloom.json")).unwrap()).unwrap();
    assert_eq!(cfg["scheme"], "ShopApp");
    assert_eq!(cfg["project"], "Shop.xcodeproj");
}

#[test]
fn init_uses_xcodebuild_list_and_flags_a_guess_among_several_app_schemes() {
    let sb = Sandbox::new();
    let repo = sb.dir("Multi");
    write_pbxproj(&repo.join("Multi.xcodeproj"));
    sb.fake_tool(
        "xcodebuild",
        r#"echo '{"project":{"name":"Multi","schemes":["Admin","Multi","MultiTests"]}}'"#,
    );
    let out = sb.run(&["init", "--repo", repo.to_str().unwrap(), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["scheme"], "Multi");
    assert_eq!(v["scheme_source"], "xcodebuild_list");
    assert_eq!(v["scheme_guessed"], true);
    assert!(v["warnings"].to_string().contains("Admin"), "{v}");
}

#[test]
fn init_announces_and_reports_a_failing_project_generator() {
    let sb = Sandbox::new();
    let repo = sb.dir("Gen");
    fs::write(repo.join("project.yml"), "name: Gen\n").unwrap();
    sb.fake_tool("xcodegen", "echo 'spec error: missing targets' >&2\nexit 3");
    let out = sb.run(&["init", "--repo", repo.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("running `xcodegen generate`"), "{err}");
    assert!(err.contains("spec error: missing targets"), "{err}");
    assert!(err.contains("--no-generate"), "{err}");
    assert!(!repo.join(".xcloom.json").exists());
}

// ---------------------------------------------------------------------------
// help text
// ---------------------------------------------------------------------------

#[test]
fn help_never_shows_an_empty_default() {
    let sb = Sandbox::new();
    for args in [
        &["build", "--help"][..],
        &["record", "--help"][..],
        &["sim", "tap", "--help"][..],
    ] {
        let out = sb.run(args);
        assert!(out.status.success());
        let txt = stdout(&out);
        assert!(
            !txt.contains("[default: \"\"]") && !txt.contains("[default: ]"),
            "{args:?}:\n{txt}"
        );
    }
}

/// A command that prints its own JSON report and then fails must leave exactly one JSON document
/// on stdout: the report. The failure goes to the exit code and stderr, not a second document.
#[test]
fn failing_report_commands_print_exactly_one_json_document() {
    let sb = Sandbox::new();
    let app = sb.dir("Broken.app");
    fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.broken</string>
<key>CFBundleExecutable</key><string>Broken</string>
</dict></plist>
"#,
    )
    .unwrap();
    let out = sb.run(&["preflight", app.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = stdout(&out);
    let docs: Vec<Value> = serde_json::Deserializer::from_str(&text)
        .into_iter::<Value>()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| panic!("stdout is not a JSON stream: {e}\n{text}"));
    assert_eq!(
        docs.len(),
        1,
        "expected one JSON document on stdout, got {}:\n{text}",
        docs.len()
    );
    assert_eq!(docs[0]["ok"], Value::Bool(false), "{text}");
    assert!(
        docs[0]["issues"].is_array(),
        "the single document must be the report itself: {text}"
    );
    assert!(
        !stderr(&out).trim().is_empty(),
        "the failure reason belongs on stderr"
    );
}

#[test]
fn git_merge_driver_roundtrip_merges_concurrent_pbxproj_branches_cleanly() {
    let sb = Sandbox::new();
    let repo = sb.dir("merge_repo");
    let xcloom_bin = env!("CARGO_BIN_EXE_xcloom");
    let xcloom_dir = Path::new(xcloom_bin).parent().unwrap();
    let path_env = format!("{}:/usr/bin:/bin", xcloom_dir.display());

    let run_git = |args: &[&str]| -> Output {
        Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env_clear()
            .env("HOME", &sb.home)
            .env("PATH", &path_env)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .unwrap()
    };

    assert!(run_git(&["init", "-q", "-b", "main"]).status.success());

    let install = Command::new(xcloom_bin)
        .args([
            "merge",
            "install-git-driver",
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install-git-driver failed: {}",
        stderr(&install)
    );
    let inst_json = json_stdout(&install);
    assert_eq!(inst_json["ok"], true);

    let pbx_path = repo.join("Demo.xcodeproj/project.pbxproj");
    fs::create_dir_all(pbx_path.parent().unwrap()).unwrap();

    let render_pbx = |extra_file: Option<(&str, &str, &str)>| -> String {
        let mut refs = String::from(
            "\t\t111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = main.swift; sourceTree = \"<group>\"; };\n",
        );
        let mut builds = String::from(
            "\t\t222222222222222222222201 /* main.swift in Sources */ = {isa = PBXBuildFile; fileRef = 111111111111111111111101 /* main.swift */; };\n",
        );
        let mut children = String::from("\t\t\t\t111111111111111111111101 /* main.swift */,\n");
        let mut phase_files =
            String::from("\t\t\t\t222222222222222222222201 /* main.swift in Sources */,\n");
        if let Some((fref, bfid, fname)) = extra_file {
            refs.push_str(&format!(
                "\t\t{fref} /* {fname} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = {fname}; sourceTree = \"<group>\"; }};\n"
            ));
            builds.push_str(&format!(
                "\t\t{bfid} /* {fname} in Sources */ = {{isa = PBXBuildFile; fileRef = {fref} /* {fname} */; }};\n"
            ));
            children.push_str(&format!("\t\t\t\t{fref} /* {fname} */,\n"));
            phase_files.push_str(&format!("\t\t\t\t{bfid} /* {fname} in Sources */,\n"));
        }
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n{builds}{refs}\t\t333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = (\n{children}\t\t\t); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (\n{phase_files}\t\t\t); }};\n\t\t666666666666666666666601 = {{isa = XCBuildConfiguration; buildSettings = {{ SWIFT_VERSION = 5.0; }}; name = Debug; }};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };

    fs::write(&pbx_path, render_pbx(None)).unwrap();
    assert!(
        run_git(&["add", ".gitattributes", "Demo.xcodeproj/project.pbxproj"])
            .status
            .success()
    );
    assert!(run_git(&["commit", "-q", "-m", "base"]).status.success());

    assert!(run_git(&["checkout", "-q", "-b", "branch-a"])
        .status
        .success());
    fs::write(
        &pbx_path,
        render_pbx(Some((
            "AAAAAAAAAAAAAAAAAAAAAA01",
            "BBBBBBBBBBBBBBBBBBBBBB01",
            "Alpha.swift",
        ))),
    )
    .unwrap();
    assert!(run_git(&["commit", "-q", "-am", "add Alpha"])
        .status
        .success());

    assert!(run_git(&["checkout", "-q", "main"]).status.success());
    assert!(run_git(&["checkout", "-q", "-b", "branch-b"])
        .status
        .success());
    fs::write(
        &pbx_path,
        render_pbx(Some((
            "CCCCCCCCCCCCCCCCCCCCCC01",
            "DDDDDDDDDDDDDDDDDDDDDD01",
            "Beta.swift",
        ))),
    )
    .unwrap();
    assert!(run_git(&["commit", "-q", "-am", "add Beta"])
        .status
        .success());

    let merge = run_git(&["merge", "--no-edit", "branch-a"]);
    assert!(
        merge.status.success(),
        "git merge with xcloom merge driver failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&merge),
        stderr(&merge)
    );
    let merged = fs::read_to_string(&pbx_path).unwrap();
    assert!(
        merged.contains("Alpha.swift"),
        "missing Alpha.swift:\n{merged}"
    );
    assert!(
        merged.contains("Beta.swift"),
        "missing Beta.swift:\n{merged}"
    );
    assert!(
        !merged.contains("<<<<<<<"),
        "conflict markers present:\n{merged}"
    );
}

#[test]
fn p0_05_4_git_merge_driver_conflict_writes_markers_preserving_both_sides() {
    let sb = Sandbox::new();
    let repo = sb.dir("conflict_repo");
    let xcloom_bin = env!("CARGO_BIN_EXE_xcloom");
    let xcloom_dir = Path::new(xcloom_bin).parent().unwrap();
    let path_env = format!("{}:/usr/bin:/bin", xcloom_dir.display());

    let run_git = |args: &[&str]| -> Output {
        Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env_clear()
            .env("HOME", &sb.home)
            .env("PATH", &path_env)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .unwrap()
    };

    assert!(run_git(&["init", "-q", "-b", "main"]).status.success());
    let install = Command::new(xcloom_bin)
        .args([
            "merge",
            "install-git-driver",
            "--repo",
            repo.to_str().unwrap(),
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed: {}",
        stderr(&install)
    );

    let pbx_path = repo.join("Demo.xcodeproj/project.pbxproj");
    fs::create_dir_all(pbx_path.parent().unwrap()).unwrap();

    let render_pbx = |swift_version: &str| -> String {
        format!(
            "// !$*UTF8*$!\n{{\n\tarchiveVersion = 1;\n\tobjectVersion = 56;\n\tobjects = {{\n\t\t333333333333333333333301 /* App */ = {{isa = PBXFileReference; explicitFileType = compiled.mach-o.executable; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};\n\t\t444444444444444444444401 = {{isa = PBXGroup; children = (333333333333333333333301,); sourceTree = \"<group>\"; }};\n\t\t555555555555555555555501 = {{isa = PBXSourcesBuildPhase; files = (); }};\n\t\t666666666666666666666601 = {{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {{\n\t\t\t\tSWIFT_VERSION = {swift_version};\n\t\t\t}};\n\t\t\tname = Debug;\n\t\t}};\n\t\t777777777777777777777701 = {{isa = XCConfigurationList; buildConfigurations = (666666666666666666666601,); defaultConfigurationName = Debug; }};\n\t\t888888888888888888888801 = {{isa = PBXNativeTarget; buildConfigurationList = 777777777777777777777701; buildPhases = (555555555555555555555501,); name = App; productName = App; productReference = 333333333333333333333301; }};\n\t\t999999999999999999999901 = {{isa = PBXProject; buildConfigurationList = 777777777777777777777701; mainGroup = 444444444444444444444401; targets = (888888888888888888888801,); }};\n\t}};\n\trootObject = 999999999999999999999901;\n}}\n"
        )
    };

    fs::write(&pbx_path, render_pbx("5.0")).unwrap();
    assert!(
        run_git(&["add", ".gitattributes", "Demo.xcodeproj/project.pbxproj"])
            .status
            .success()
    );
    assert!(run_git(&["commit", "-q", "-m", "base"]).status.success());

    assert!(run_git(&["checkout", "-q", "-b", "branch-theirs"])
        .status
        .success());
    fs::write(&pbx_path, render_pbx("6.0")).unwrap();
    assert!(run_git(&["commit", "-q", "-am", "swift 6.0"])
        .status
        .success());

    assert!(run_git(&["checkout", "-q", "main"]).status.success());
    assert!(run_git(&["checkout", "-q", "-b", "branch-ours"])
        .status
        .success());
    fs::write(&pbx_path, render_pbx("5.9")).unwrap();
    assert!(run_git(&["commit", "-q", "-am", "swift 5.9"])
        .status
        .success());

    // Real git merge with conflicting SWIFT_VERSION (5.9 vs 6.0) MUST exit non-zero
    // AND write 3-way conflict markers containing BOTH 5.9 and 6.0 into project.pbxproj!
    let merge = run_git(&["merge", "--no-edit", "branch-theirs"]);
    assert!(
        !merge.status.success(),
        "conflicting SWIFT_VERSION merge MUST exit non-zero"
    );
    let conflicted = fs::read_to_string(&pbx_path).unwrap();
    assert!(
        conflicted.contains("<<<<<<<")
            && conflicted.contains("=======")
            && conflicted.contains(">>>>>>>"),
        "conflicted project.pbxproj MUST contain standard 3-way conflict markers, got:\n{conflicted}"
    );
    assert!(
        conflicted.contains("SWIFT_VERSION = 5.9;") && conflicted.contains("SWIFT_VERSION = 6.0;"),
        "conflicted project.pbxproj MUST preserve BOTH ours (5.9) and theirs (6.0), got:\n{conflicted}"
    );
    let merge_err = stderr(&merge);
    assert!(
        merge_err.contains("SWIFT_VERSION") || merge_err.contains("conflict"),
        "stderr must report semantic conflict details, got:\n{merge_err}"
    );

    // Also verify `xcloom merge xcstrings` writes conflict markers preserving BOTH sides on conflict.
    let xs_dir = sb.dir("xcstrings_conflict");
    let xs_base = xs_dir.join("base.xcstrings");
    let xs_ours = xs_dir.join("ours.xcstrings");
    let xs_theirs = xs_dir.join("theirs.xcstrings");
    fs::write(
        &xs_base,
        "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Base\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
    )
    .unwrap();
    fs::write(
        &xs_ours,
        "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello Ours\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
    )
    .unwrap();
    fs::write(
        &xs_theirs,
        "{\n  \"sourceLanguage\" : \"en\",\n  \"strings\" : {\n    \"greeting\" : {\n      \"localizations\" : {\n        \"en\" : {\n          \"stringUnit\" : {\n            \"state\" : \"translated\",\n            \"value\" : \"Hello Theirs\"\n          }\n        }\n      }\n    }\n  },\n  \"version\" : \"1.0\"\n}\n",
    )
    .unwrap();

    let xs_out = Command::new(xcloom_bin)
        .args([
            "merge",
            "xcstrings",
            xs_base.to_str().unwrap(),
            xs_ours.to_str().unwrap(),
            xs_theirs.to_str().unwrap(),
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        !xs_out.status.success(),
        "conflicting xcstrings merge must exit non-zero"
    );
    let xs_conflicted = fs::read_to_string(&xs_ours).unwrap();
    assert!(
        xs_conflicted.contains("<<<<<<<")
            && xs_conflicted.contains("=======")
            && xs_conflicted.contains(">>>>>>>"),
        "conflicted xcstrings must contain 3-way conflict markers, got:\n{xs_conflicted}"
    );
    assert!(
        xs_conflicted.contains("Hello Ours") && xs_conflicted.contains("Hello Theirs"),
        "conflicted xcstrings must preserve both sides, got:\n{xs_conflicted}"
    );
    assert!(
        stderr(&xs_out).contains("greeting"),
        "xcstrings stderr must list conflicted key, got:\n{}",
        stderr(&xs_out)
    );
    // With --json the conflict report is the one document, with the shared error object.
    let xs_ours_json = xs_dir.join("ours-json.xcstrings");
    fs::write(
        &xs_ours_json,
        fs::read_to_string(&xs_theirs)
            .unwrap()
            .replace("Hello Theirs", "Hello Ours"),
    )
    .unwrap();
    let xs_json = sb.run(&[
        "merge",
        "xcstrings",
        xs_base.to_str().unwrap(),
        xs_ours_json.to_str().unwrap(),
        xs_theirs.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(xs_json.status.code(), Some(1), "{}", stderr(&xs_json));
    let doc = json_stdout(&xs_json);
    assert_eq!(doc["ok"], Value::Bool(false));
    assert_eq!(doc["status"], "conflict");
    // `merge_conflict` is the documented code for a merge that left conflicts (skills/xcloom).
    assert_eq!(doc["error"]["code"], "merge_conflict");
    assert!(doc["error"]["message"]
        .as_str()
        .unwrap()
        .contains("1 conflict(s)"));

    // Also verify parse failure fallback writes conflict markers preserving both sides.
    let bad_dir = sb.dir("pbx_parse_fail");
    let bad_base = bad_dir.join("base.pbxproj");
    let bad_ours = bad_dir.join("ours.pbxproj");
    let bad_theirs = bad_dir.join("theirs.pbxproj");
    fs::write(&bad_base, "// broken\n{\n  key = base;\n").unwrap();
    fs::write(&bad_ours, "// broken\n{\n  key = ours_val;\n").unwrap();
    fs::write(&bad_theirs, "// broken\n{\n  key = theirs_val;\n").unwrap();

    let bad_out = Command::new(xcloom_bin)
        .args([
            "merge",
            "pbxproj",
            bad_base.to_str().unwrap(),
            bad_ours.to_str().unwrap(),
            bad_theirs.to_str().unwrap(),
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        !bad_out.status.success(),
        "parse failure must exit non-zero"
    );
    let bad_conflicted = fs::read_to_string(&bad_ours).unwrap();
    assert!(
        bad_conflicted.contains("<<<<<<<")
            && bad_conflicted.contains("ours_val")
            && bad_conflicted.contains("theirs_val"),
        "parse failure fallback must write conflict markers with both sides, got:\n{bad_conflicted}"
    );

    // Also verify pure-Rust 3-way fallback works with empty PATH (no git binary available).
    let nogit_dir = sb.dir("pbx_nogit");
    let nogit_base = nogit_dir.join("base.pbxproj");
    let nogit_ours = nogit_dir.join("ours.pbxproj");
    let nogit_theirs = nogit_dir.join("theirs.pbxproj");
    fs::write(&nogit_base, render_pbx("5.0")).unwrap();
    fs::write(&nogit_ours, render_pbx("5.9")).unwrap();
    fs::write(&nogit_theirs, render_pbx("6.0")).unwrap();

    let nogit_out = Command::new(xcloom_bin)
        .args([
            "merge",
            "pbxproj",
            nogit_base.to_str().unwrap(),
            nogit_ours.to_str().unwrap(),
            nogit_theirs.to_str().unwrap(),
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        !nogit_out.status.success(),
        "no-git conflict must exit non-zero"
    );
    let nogit_conflicted = fs::read_to_string(&nogit_ours).unwrap();
    assert!(
        nogit_conflicted.contains("<<<<<<< ours")
            && nogit_conflicted.contains("=======")
            && nogit_conflicted.contains(">>>>>>> theirs")
            && nogit_conflicted.contains("SWIFT_VERSION = 5.9;")
            && nogit_conflicted.contains("SWIFT_VERSION = 6.0;"),
        "pure-Rust fallback without git must write conflict markers preserving both sides, got:\n{nogit_conflicted}"
    );
}

#[test]
fn car_compile_json_emits_structured_unsupported_code_and_empty_car_path_null() {
    let sb = Sandbox::new();
    let xcloom_bin = env!("CARGO_BIN_EXE_xcloom");

    // 1. Unsupported asset catalogs (PDF XObject, SVG <radialGradient>, SVG <!ENTITY>, unknown
    //    system color) MUST exit non-zero and emit JSON `error.code == "XCLOOM-CAR-UNSUPPORTED"`.
    let cases: &[(&str, &str, &str, &str, &[u8])] = &[
        (
            "pdf_xobject",
            "Icon.imageset",
            r#"{"images":[{"idiom":"universal","filename":"icon.pdf"}]}"#,
            "icon.pdf",
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 24 24] /Contents 4 0 R /Resources << /XObject << /Fm1 5 0 R >> >> >>\nendobj\n4 0 obj\n<< /Length 7 >>\nstream\n/Fm1 Do\nendstream\nendobj\n5 0 obj\n<< /Type /XObject /Subtype /Form /BBox [0 0 24 24] /Length 23 >>\nstream\n1 0 0 rg 0 0 24 24 re f\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
        ),
        (
            // <linearGradient> renders since xcloom-car learned it; radial gradients still do not.
            "svg_radial_gradient",
            "Brand.imageset",
            r#"{"images":[{"idiom":"universal","filename":"brand.svg"}]}"#,
            "brand.svg",
            br##"<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><defs><radialGradient id="g"><stop offset="0%" stop-color="#ff0000"/><stop offset="100%" stop-color="#0000ff"/></radialGradient></defs><rect width="32" height="32" fill="url(#g)"/></svg>"##,
        ),
        (
            "svg_entity",
            "Support.imageset",
            r#"{"images":[{"idiom":"universal","filename":"support.svg"}]}"#,
            "support.svg",
            br#"<!DOCTYPE svg [ <!ENTITY ns_svg "http://www.w3.org/2000/svg"> ]><svg xmlns="&ns_svg;" width="24" height="24"><rect width="24" height="24"/></svg>"#,
        ),
        (
            "unknown_system_color",
            "Mystery.colorset",
            r#"{"colors":[{"idiom":"universal","color":{"platform":"universal","reference":"notARealSystemColor"}}]}"#,
            "unused.txt",
            b"",
        ),
    ];

    for (label, set_dir_name, contents_json, asset_file, asset_bytes) in cases {
        let xc = sb.dir(&format!("{label}.xcassets"));
        let set_dir = xc.join(set_dir_name);
        fs::create_dir_all(&set_dir).unwrap();
        fs::write(
            xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(set_dir.join("Contents.json"), contents_json).unwrap();
        if !asset_bytes.is_empty() {
            fs::write(set_dir.join(asset_file), asset_bytes).unwrap();
        }
        let out_dir = sb.dir(&format!("{label}_out"));
        let out = Command::new(xcloom_bin)
            .args([
                "car",
                "compile",
                xc.to_str().unwrap(),
                "--out",
                out_dir.to_str().unwrap(),
                "--platform",
                "ios",
                "--json",
            ])
            .env_clear()
            .env("HOME", &sb.home)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{label}: expected non-zero exit code, stdout={}",
            stdout(&out)
        );
        let parsed: Value = serde_json::from_str(&stdout(&out)).unwrap_or_else(|e| {
            panic!("{label}: stdout must be valid JSON ({e}): {}", stdout(&out))
        });
        assert_eq!(parsed["ok"], Value::Bool(false), "{label}: {parsed}");
        assert_eq!(
            parsed["error"]["code"].as_str(),
            Some("XCLOOM-CAR-UNSUPPORTED"),
            "{label}: error.code must be XCLOOM-CAR-UNSUPPORTED, got {parsed}"
        );
        assert!(
            !out_dir.join("Assets.car").exists(),
            "{label}: must not write Assets.car on rejection"
        );
    }

    // 2. Empty 0-rendition catalog: exit 0, no Assets.car written, JSON `car_path: null`,
    //    and text mode does not print a nonexistent `Assets.car` path.
    let empty_xc = sb.dir("Empty.xcassets");
    fs::write(
        empty_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let empty_json_out_dir = sb.dir("empty_json_out");
    let json_res = Command::new(xcloom_bin)
        .args([
            "car",
            "compile",
            empty_xc.to_str().unwrap(),
            "--out",
            empty_json_out_dir.to_str().unwrap(),
            "--platform",
            "ios",
            "--json",
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .output()
        .unwrap();
    assert!(
        json_res.status.success(),
        "empty catalog must exit 0, stderr={}",
        stderr(&json_res)
    );
    let parsed: Value = serde_json::from_str(&stdout(&json_res)).unwrap();
    assert!(
        parsed["car_path"].is_null(),
        "empty catalog JSON car_path must be null, got: {parsed}"
    );
    assert_eq!(parsed["car_bytes"], 0);
    assert_eq!(parsed["rendition_count"], 0);
    assert!(!empty_json_out_dir.join("Assets.car").exists());

    let empty_text_out_dir = sb.dir("empty_text_out");
    let text_res = Command::new(xcloom_bin)
        .args([
            "car",
            "compile",
            empty_xc.to_str().unwrap(),
            "--out",
            empty_text_out_dir.to_str().unwrap(),
            "--platform",
            "ios",
        ])
        .env_clear()
        .env("HOME", &sb.home)
        .output()
        .unwrap();
    assert!(text_res.status.success());
    let text_stdout = stdout(&text_res);
    assert!(
        text_stdout.contains("no Assets.car written"),
        "empty catalog text output should state no Assets.car written, got: {text_stdout}"
    );
    assert!(!text_stdout.contains(&empty_text_out_dir.join("Assets.car").display().to_string()));
    assert!(!empty_text_out_dir.join("Assets.car").exists());
}

/// Real subprocess contract for `ci report --json --fail-on-error` (G5 + G22) and
/// `frameworks snapshot verify --json` (G10): both must emit strictly one valid JSON document on
/// stdout with `ok: false` and exit 1.
#[test]
fn ci_report_and_frameworks_snapshot_verify_fail_with_single_ok_false_json() {
    let sb = Sandbox::new();

    // 1. G5 + G22: `ci report --max-size-delta-bytes` without `--baseline` + `--json --fail-on-error`
    let app = sb.dir("BudgetApp.app");
    fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.budget</string>
<key>CFBundleExecutable</key><string>BudgetApp</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
    )
    .unwrap();
    let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe];
    macho.resize(68, 0);
    fs::write(app.join("BudgetApp"), &macho).unwrap();

    for argv in [
        vec![
            "ci",
            "report",
            app.to_str().unwrap(),
            "--method",
            "development",
            "--max-size-delta-bytes",
            "1024",
            "--json",
            "--fail-on-error",
        ],
        vec![
            "--json",
            "ci",
            "report",
            app.to_str().unwrap(),
            "--method",
            "development",
            "--max-size-delta-bytes",
            "1024",
            "--fail-on-error",
        ],
    ] {
        let out = sb.run(&argv);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{argv:?}: expected exit 1, stderr={}",
            stderr(&out)
        );
        let text = stdout(&out);
        let docs: Vec<Value> = serde_json::Deserializer::from_str(&text)
            .into_iter::<Value>()
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| panic!("{argv:?}: stdout is not valid JSON stream ({e}):\n{text}"));
        assert_eq!(
            docs.len(),
            1,
            "{argv:?}: expected exactly ONE JSON document on stdout, got {}:\n{text}",
            docs.len()
        );
        assert_eq!(docs[0]["ok"], Value::Bool(false), "{argv:?}: {}", docs[0]);
        assert_eq!(
            docs[0]["passed"],
            Value::Bool(false),
            "{argv:?}: {}",
            docs[0]
        );
        assert!(
            docs[0]["size_budget_exceeded"]
                .as_str()
                .is_some_and(|s| s.contains("baseline size diff is missing")),
            "{argv:?}: {}",
            docs[0]
        );
    }

    // 2. G10: `frameworks snapshot verify --json` on an unverified directory -> single JSON with ok=false, valid=false, exit 1.
    let pods = sb.dir("Pods");
    let store = sb.dir("snap-store");
    let lockfile = sb.root.join("Podfile.lock");
    fs::write(&lockfile, "PODS:\n  - React (0.79.0)\n").unwrap();

    let out = sb.run(&[
        "frameworks",
        "snapshot",
        "verify",
        "--dir",
        pods.to_str().unwrap(),
        "--lockfile",
        lockfile.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 on invalid snapshot verify, stderr={}",
        stderr(&out)
    );
    let text = stdout(&out);
    let docs: Vec<Value> = serde_json::Deserializer::from_str(&text)
        .into_iter::<Value>()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| panic!("stdout is not valid JSON stream ({e}):\n{text}"));
    assert_eq!(
        docs.len(),
        1,
        "expected exactly ONE JSON document on stdout, got {}:\n{text}",
        docs.len()
    );
    assert_eq!(docs[0]["ok"], Value::Bool(false), "{}", docs[0]);
    assert_eq!(docs[0]["valid"], Value::Bool(false), "{}", docs[0]);
}

fn write_png(path: &Path, rgba: [u8; 4]) {
    let file = fs::File::create(path).unwrap();
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), 4, 4);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().unwrap();
    w.write_image_data(&rgba.repeat(16)).unwrap();
}

fn demo_app(root: &Path, name: &str, payload: &[u8]) -> PathBuf {
    let app = root.join(name).join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("payload.txt"), payload).unwrap();
    app
}

/// Every command that prints a JSON result and then exits non-zero says `ok: false` with the
/// shared `error` object; the same commands exit 0 with `ok: true` when they pass.
#[test]
fn json_ok_matches_the_exit_status() {
    let sb = Sandbox::new();
    let dir = sb.dir("work");
    let (red, red2, blue) = (
        dir.join("red.png"),
        dir.join("red2.png"),
        dir.join("blue.png"),
    );
    write_png(&red, [255, 0, 0, 255]);
    write_png(&red2, [255, 0, 0, 255]);
    write_png(&blue, [0, 0, 255, 255]);
    let (a, b, c) = (
        demo_app(&dir, "a", b"same"),
        demo_app(&dir, "b", b"same"),
        demo_app(&dir, "c", b"changed"),
    );
    let p = |p: &Path| p.to_str().unwrap().to_string();
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let cases: Vec<(Vec<String>, i32, Option<&str>)> = vec![
        (
            argv(&["sim", "diff", &p(&red), &p(&blue), "--json"]),
            1,
            Some("sim_diff_failed"),
        ),
        (
            argv(&["sim", "diff", &p(&red), &p(&red2), "--json"]),
            0,
            None,
        ),
        (
            argv(&[
                "verify",
                "diff-ipa",
                &p(&a),
                &p(&c),
                "--no-codesign",
                "--json",
            ]),
            1,
            Some("not_equivalent"),
        ),
        (
            argv(&[
                "verify",
                "diff-ipa",
                &p(&a),
                &p(&b),
                "--no-codesign",
                "--json",
            ]),
            0,
            None,
        ),
    ];
    for (args, want_exit, want_code) in cases {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = sb.run(&args);
        let doc = json_stdout(&out);
        let label = args[..2].join(" ");
        assert_eq!(out.status.code(), Some(want_exit), "{label}: {doc}");
        assert_eq!(doc["ok"], Value::Bool(want_exit == 0), "{label}: {doc}");
        match want_code {
            Some(code) => {
                assert_eq!(doc["error"]["code"], code, "{label}: {doc}");
                assert_eq!(doc["error"]["exit_code"], want_exit, "{label}: {doc}");
            }
            None => assert!(doc.get("error").is_none(), "{label}: {doc}"),
        }
    }
}

/// Real binary end-to-end verification that `xcloom --json <family> ...` produces valid JSON
/// identically to `xcloom <family> ... --json` across all 8 previously dropped subcommand
/// families (`canvas`, `ota`, `tunnel`, `skill`, `toolchain`, `macos-ui`, `device`, `server`),
/// and that `device runner attach` + `device tree --bundle-id` call `POST /wda/apps/launch`.
#[test]
fn global_json_matches_local_json_across_all_eight_families_and_device_runner_attach() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let sb = Sandbox::new();
    fs::create_dir_all(sb.root.join("tmp")).unwrap();

    // Helper comparing `xcloom --json <args>` vs `xcloom <args> --json`.
    let assert_pair_json = |args: &[&str], want_exit: i32| -> (Value, Value) {
        let mut g_argv = vec!["--json"];
        g_argv.extend_from_slice(args);
        let mut l_argv = args.to_vec();
        l_argv.push("--json");

        let g_out = sb.run(&g_argv);
        assert_eq!(
            g_out.status.code(),
            Some(want_exit),
            "global {g_argv:?}: stdout={} stderr={}",
            stdout(&g_out),
            stderr(&g_out)
        );
        let l_out = sb.run(&l_argv);
        assert_eq!(
            l_out.status.code(),
            Some(want_exit),
            "local {l_argv:?}: stdout={} stderr={}",
            stdout(&l_out),
            stderr(&l_out)
        );
        (json_stdout(&g_out), json_stdout(&l_out))
    };

    // 1. Canvas (`hot-flags` + `init`)
    let (cg, cl) = assert_pair_json(&["canvas", "hot-flags"], 0);
    assert_eq!(cg, cl);
    assert_eq!(cg["ok"], true);
    assert!(cg["swiftc_flags"].is_array());

    let canvas_repo = sb.dir("canvas-repo");
    let (ig, il) = assert_pair_json(
        &["canvas", "init", "--repo", canvas_repo.to_str().unwrap()],
        0,
    );
    assert_eq!(ig["ok"], true);
    assert_eq!(il["ok"], true);
    assert_eq!(ig["root_node_id"], il["root_node_id"]);

    // 2. Ota (`--dry-run --adhoc-inspect` against a minimal .app bundle)
    let ota_app = sb.dir("ota-app/Demo.app");
    fs::write(
        ota_app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.acme.OtaDemo</string>
  <key>CFBundleDisplayName</key><string>OtaDemo</string>
  <key>CFBundleName</key><string>OtaDemo</string>
  <key>CFBundleExecutable</key><string>OtaDemo</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(ota_app.join("OtaDemo"), b"\xcf\xfa\xed\xfe\x00\x00\x00\x00").unwrap();
    let (og, ol) = assert_pair_json(
        &[
            "ota",
            ota_app.to_str().unwrap(),
            "--dry-run",
            "--adhoc-inspect",
        ],
        0,
    );
    assert_eq!(og["ok"], true);
    assert_eq!(ol["ok"], true);
    assert_eq!(og["status"], "dry_run");
    assert_eq!(og["bundle_id"], "com.acme.OtaDemo");
    assert_eq!(ol["bundle_id"], "com.acme.OtaDemo");

    // 3. Tunnel (`devices`)
    let (tg, tl) = assert_pair_json(&["tunnel", "devices"], 0);
    assert_eq!(tg["ok"], true);
    assert_eq!(tl["ok"], true);
    assert!(tg["devices"].is_array());

    // 4. Skill (`status`)
    let (sg, sl) = assert_pair_json(&["skill", "status"], 0);
    assert_eq!(sg, sl);
    assert_eq!(sg["ok"], true);
    assert!(sg["bundled_skills"].is_array());

    // 5. Toolchain (`setup-script` + `dockerfile`)
    let (tcg, tcl) = assert_pair_json(&["toolchain", "setup-script", "--arch", "x86_64"], 0);
    assert_eq!(tcg, tcl);
    assert_eq!(tcg["ok"], true);
    assert!(tcg["script"].is_string());

    let (dfg, dfl) = assert_pair_json(&["toolchain", "dockerfile"], 0);
    assert_eq!(dfg, dfl);
    assert_eq!(dfg["ok"], true);
    assert!(dfg["dockerfile"].is_string());

    // 6. MacosUi (`tap` / `type` / `screenshot` accept `--json` globally and locally; without an
    //    accessibility target both emit a single JSON error envelope instead of plain text)
    let shot_p = sb.root.join("mac-shot.png");
    for rest in [
        &[
            "macos-ui",
            "tap",
            "@e1",
            "--bundle",
            "com.acme.NoSuchMacApp",
        ][..],
        &[
            "macos-ui",
            "type",
            "hi",
            "--bundle",
            "com.acme.NoSuchMacApp",
        ][..],
        &[
            "macos-ui",
            "screenshot",
            shot_p.to_str().unwrap(),
            "--bundle",
            "com.acme.NoSuchMacApp",
        ][..],
    ] {
        let (mg, ml) = assert_pair_json(rest, 1);
        assert_eq!(mg["ok"], false, "{rest:?}: {mg}");
        assert_eq!(ml["ok"], false, "{rest:?}: {ml}");
    }

    // 7. Device (`export-agent`, `runner status`, AND live mock HTTP runner for `runner attach`
    //    + `tree --bundle-id`)
    let agent_g_dir = sb.root.join("agent-global");
    let agent_l_dir = sb.root.join("agent-local");
    let g_agent = sb.run(&[
        "--json",
        "device",
        "export-agent",
        agent_g_dir.to_str().unwrap(),
    ]);
    assert_eq!(g_agent.status.code(), Some(0), "{}", stderr(&g_agent));
    let l_agent = sb.run(&[
        "device",
        "export-agent",
        agent_l_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(l_agent.status.code(), Some(0), "{}", stderr(&l_agent));
    assert_eq!(json_stdout(&g_agent)["ok"], true);
    assert_eq!(json_stdout(&l_agent)["ok"], true);

    let (rsg, rsl) = assert_pair_json(&["device", "runner", "status"], 1);
    assert_eq!(rsg["state"], "unavailable");
    assert_eq!(rsl["state"], "unavailable");

    // Mock XCLoomDeviceRunner server verifying `POST /wda/apps/launch` end-to-end through the real CLI binary!
    let runner_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let runner_port = runner_listener.local_addr().unwrap().port();
    let active_app = Arc::new(Mutex::new("com.apple.springboard".to_string()));
    let launch_requests = Arc::new(Mutex::new(Vec::<Value>::new()));
    let active_srv = Arc::clone(&active_app);
    let launches_srv = Arc::clone(&launch_requests);
    std::thread::spawn(move || {
        for conn in runner_listener.incoming() {
            let Ok(mut stream) = conn else { return };
            let active_srv = Arc::clone(&active_srv);
            let launches_srv = Arc::clone(&launches_srv);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut parts = line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let mut cl = 0usize;
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut req_body = vec![0u8; cl];
                    if cl > 0 {
                        reader.read_exact(&mut req_body).unwrap();
                    }
                    let body = match (method, path) {
                        ("GET", "/status") => {
                            let cur = active_srv.lock().unwrap().clone();
                            serde_json::json!({
                                "sessionId": "xcloom-1",
                                "value": {
                                    "ready": true,
                                    "runner": "xcloom-device-runner",
                                    "activeBundleId": cur,
                                    "os": {"name": "iOS", "version": "27.1"}
                                }
                            })
                            .to_string()
                        }
                        ("POST", "/wda/apps/launch") => {
                            let v: Value = serde_json::from_slice(&req_body).unwrap();
                            let bid = v["bundleId"].as_str().unwrap().to_string();
                            *active_srv.lock().unwrap() = bid.clone();
                            launches_srv.lock().unwrap().push(v);
                            serde_json::json!({"sessionId": "xcloom-1", "value": {"bundleId": bid}})
                                .to_string()
                        }
                        ("POST", "/xcloom/act") => {
                            let cur = active_srv.lock().unwrap().clone();
                            serde_json::json!({
                                "ok": true,
                                "detail": format!("executed tree on {cur}"),
                                "viewport": {"width": 393.0, "height": 852.0},
                                "tree": {
                                    "type": "Application",
                                    "label": cur,
                                    "frame": {"x": 0.0, "y": 0.0, "width": 393.0, "height": 852.0},
                                    "children": [{
                                        "type": "Button",
                                        "label": format!("AppBtn:{cur}"),
                                        "enabled": true,
                                        "frame": {"x": 16.0, "y": 80.0, "width": 120.0, "height": 44.0}
                                    }]
                                }
                            })
                            .to_string()
                        }
                        _ => r#"{"error":"not_found"}"#.to_string(),
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(hdr.as_bytes()).is_err()
                        || stream.write_all(body.as_bytes()).is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let port_str = runner_port.to_string();
    let g_attach = sb.run(&[
        "--json",
        "device",
        "runner",
        "attach",
        "com.acme.BinAttach",
        "--port",
        &port_str,
        "--",
        "-UITest",
    ]);
    assert_eq!(g_attach.status.code(), Some(0), "{}", stderr(&g_attach));
    let attach_doc = json_stdout(&g_attach);
    assert_eq!(attach_doc["ok"], true);
    assert_eq!(attach_doc["bundle_id"], "com.acme.BinAttach");
    assert_eq!(attach_doc["arguments"], serde_json::json!(["-UITest"]));

    let (trg, trl) = assert_pair_json(
        &[
            "device",
            "tree",
            "--port",
            &port_str,
            "--bundle-id",
            "com.acme.BinTree",
        ],
        0,
    );
    assert_eq!(trg["ok"], true);
    assert_eq!(trl["ok"], true);
    assert!(
        trg["compact_tree"]
            .as_str()
            .unwrap_or("")
            .contains("AppBtn:com.acme.BinTree"),
        "{trg}"
    );
    assert!(
        trl["compact_tree"]
            .as_str()
            .unwrap_or("")
            .contains("AppBtn:com.acme.BinTree"),
        "{trl}"
    );
    {
        let launches = launch_requests.lock().unwrap();
        assert_eq!(
            launches.len(),
            2,
            "second tree call with same --bundle-id must skip relaunch: {launches:?}"
        );
        assert_eq!(
            launches[0],
            serde_json::json!({"bundleId": "com.acme.BinAttach", "arguments": ["-UITest"]})
        );
        assert_eq!(
            launches[1],
            serde_json::json!({"bundleId": "com.acme.BinTree", "arguments": []})
        );
    }

    // 8. Server admin subcommands (`workers`, `tokens`, `users`, `keys`) against a local mock admin API.
    #[cfg(feature = "cloud-server")]
    {
        let srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_port = srv_listener.local_addr().unwrap().port();
        let fail_keys = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_keys_srv = Arc::clone(&fail_keys);
        std::thread::spawn(move || {
            for conn in srv_listener.incoming() {
                let Ok(mut stream) = conn else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let _method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut cl = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut req_body = vec![0u8; cl];
                if cl > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }
                let body = if path.starts_with("/v1/admin/workers") {
                    r#"{"workers":[]}"#.to_string()
                } else if path.starts_with("/v1/tokens") {
                    r#"{"tokens":[]}"#.to_string()
                } else if path.starts_with("/v1/admin/users/") {
                    r#"{"revoked_passkeys":1}"#.to_string()
                } else if path.starts_with("/v1/admin/keys/rotate-reencrypt") {
                    if fail_keys_srv.load(std::sync::atomic::Ordering::SeqCst) {
                        r#"{"rotated":1,"already_current":0,"failed":2}"#.to_string()
                    } else {
                        r#"{"rotated":1,"already_current":2,"failed":0}"#.to_string()
                    }
                } else {
                    r#"{"detail":"not found"}"#.to_string()
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });

        let url = format!("http://127.0.0.1:{srv_port}");
        for rest in [
            &[
                "server",
                "workers",
                "list",
                "--url",
                &url,
                "--admin-token",
                "adm",
            ][..],
            &[
                "server",
                "tokens",
                "list",
                "--url",
                &url,
                "--admin-token",
                "adm",
            ][..],
            &[
                "server",
                "users",
                "reset-passkeys",
                "slot-1",
                "--url",
                &url,
                "--admin-token",
                "adm",
            ][..],
            &[
                "server",
                "keys",
                "rotate-reencrypt",
                "--url",
                &url,
                "--admin-token",
                "adm",
            ][..],
        ] {
            let (vg, vl) = assert_pair_json(rest, 0);
            assert_eq!(vg, vl, "{rest:?}");
            assert_eq!(vg["ok"], true, "{rest:?}: {vg}");
        }

        // Partial key rotation failure must emit a single JSON document with `ok: false` + `error`!
        fail_keys.store(true, std::sync::atomic::Ordering::SeqCst);
        let (fg, fl) = assert_pair_json(
            &[
                "server",
                "keys",
                "rotate-reencrypt",
                "--url",
                &url,
                "--admin-token",
                "adm",
            ],
            1,
        );
        assert_eq!(fg["ok"], false, "{fg}");
        assert_eq!(fl["ok"], false, "{fl}");
        assert_eq!(fg["failed"], 2, "{fg}");
        assert!(fg["error"]["message"].is_string(), "{fg}");
    }
}

/// install.sh, and scripts after it, check the install with `xcloom --version` or
/// `xcloom version`. On a fresh install both print the version alone: the one-time telemetry
/// notice waits for the next real command, which still shows it. Telemetry is left on here (no
/// `DO_NOT_TRACK`) and pointed at a closed loopback port; the run that shows the notice sends
/// nothing.
#[test]
fn version_checks_never_show_the_first_run_telemetry_notice() {
    let sb = Sandbox::new();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_xcloom"))
            .args(args)
            .env_clear()
            .env("HOME", &sb.home)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", sb.dir("tmp"))
            .env("XCLOOM_TELEMETRY_URL", "http://127.0.0.1:9/v1/events")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    const NOTICE: &str = "collects anonymous usage stats";
    for args in [&["version"][..], &["--version"][..], &["version"][..]] {
        let out = run(args);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains(NOTICE), "{args:?}: {}", stderr(&out));
        assert!(
            stdout(&out).starts_with("xcloom "),
            "{args:?}: {}",
            stdout(&out)
        );
    }
    let next = run(&["explain", "invalid_config"]);
    assert!(stderr(&next).contains(NOTICE), "{}", stderr(&next));
}
