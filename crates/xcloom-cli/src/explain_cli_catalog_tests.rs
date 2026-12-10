use crate::Cli;
use clap::Parser;
use std::collections::BTreeSet;
use std::path::Path;
use xcloom_core::explain::{catalog_example_lines, explain_error_text};
use xcloom_test_support::rust_src::{
    is_cfg_test_attr, skip_rust_non_code, strip_cfg_test_items, try_parse_outer_attr,
};

/// Error lines that reach the entries implemented in `explain_error_text` (not the table).
const LEGACY_FIXTURES: &[&str] = &[
    "ERROR: Install failed: ApplicationVerificationFailed (0xe800003a)",
    "Failed to install on device (0xe800801c): profile doesn't include the currently selected device",
    "error 0xe8008015 (A valid provisioning profile for this executable was not found.)",
    "ERROR ITMS-90046: Invalid Code Signing Entitlements (get-task-allow)",
    "ERROR ITMS-90087: Unsupported Architectures [x86_64]",
    "ITMS-91053: Missing API declaration",
    "XCLOOM-252-COV binary contains __xcloom_scov section",
    "codesign failed with errSecInternalComponent",
    "error: Module compiled with Swift 5.10 cannot be imported by the Swift 6.0.2 compiler",
    "fatal error: malformed or corrupted AST file",
    "error: Multiple commands produce '/DD/App.app/Info.plist'",
    "error: Sandbox: rsync(1) deny(1) file-read-data /work/a.sh",
    "xcode-select: error: tool 'xcodebuild' requires Xcode",
    "error: /work/Pods/Target Support Files/Pods-App/Pods-App.debug.xcconfig: unable to open file",
    "xcodebuild: error: Could not resolve package dependencies",
    "Timed out waiting for simulator to boot",
    "error: Apple Development: ambiguous (matches \"A\" and \"B\")",
    "{\"engine_fallback_reason\": \"custom Run Script phase\"}",
];

/// Turns a suggested command into argv: drops the `<` `>` around placeholders, so
/// `xcloom sim boot <UDID>` parses as `xcloom sim boot UDID`. A prose note such as `(start over)`
/// is not dropped: it would reach the shell, so it must fail to parse here.
fn command_argv(cmd: &str) -> Vec<String> {
    cmd.split_whitespace()
        .map(|w| w.replace(['<', '>'], ""))
        .collect()
}

#[test]
fn every_suggested_xcloom_command_parses() {
    let mut checked = 0;
    let fixtures = LEGACY_FIXTURES
        .iter()
        .copied()
        .chain(catalog_example_lines());
    for fixture in fixtures {
        let rep = explain_error_text(fixture, None);
        assert!(rep.matched, "fixture did not match: {fixture}");
        for d in &rep.diagnoses {
            for cmd in &d.suggested_commands {
                if !cmd.starts_with("xcloom ") {
                    continue;
                }
                let argv = command_argv(cmd);
                if let Err(e) = Cli::try_parse_from(&argv) {
                    panic!("{}: suggested command `{cmd}` does not parse: {e}", d.id);
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 30, "only {checked} commands checked");
}

/// `XCLOOM-SIGN-KEYCHAIN-UNIMPORTED` hints name commands in their text; each must parse, and so
/// must what `explain` suggests for them. A hint for `archive` never offers a simulator build.
#[test]
fn keychain_hint_commands_parse_and_fit_the_command() {
    use xcloom_asc::{
        select_unimported_keychain_identity_error_for, IdentityChannel, KeychainDiscoveryReport,
        KeychainHintTarget, KeychainIdentitySummary,
    };
    use xcloom_core::config::ApplePlatform;
    let id = |cn: &str, channel| KeychainIdentitySummary {
        team_id: "TEAMHINT01".into(),
        common_name: cn.into(),
        sha1_fingerprint: "a".repeat(40),
        sha256_fingerprint: "b".repeat(64),
        serial_hex: "01".into(),
        not_after_unix: 2_000_000_000,
        expired: false,
        channel,
        has_private_key: true,
        trusted_by_macos: true,
        matching_local_profile_count: 0,
        imported_in_xcloom: false,
    };
    let mut rep = KeychainDiscoveryReport::default();
    rep.identities_by_team.insert(
        "TEAMHINT01".into(),
        vec![
            id(
                "Developer ID Application: Example (TEAMHINT01)",
                IdentityChannel::Distribution,
            ),
            id(
                "Apple Development: Example (TEAMHINT01)",
                IdentityChannel::Development,
            ),
        ],
    );
    let cases = [
        (ApplePlatform::Ios, IdentityChannel::Distribution, false),
        (ApplePlatform::Ios, IdentityChannel::Development, true),
        (ApplePlatform::MacOs, IdentityChannel::Distribution, false),
    ];
    for (platform, channel, simulator_alternative) in cases {
        let target = KeychainHintTarget {
            platform: Some(platform),
            simulator_alternative,
        };
        let hint = select_unimported_keychain_identity_error_for(
            &rep,
            Some("TEAMHINT01"),
            Some(channel),
            &target,
        )
        .expect("hint");
        let text = hint.to_string();
        let mut commands: Vec<String> = text
            .split('`')
            .filter(|s| s.starts_with("xcloom "))
            .map(String::from)
            .collect();
        commands.extend(hint.suggested_command.clone());
        let rep_explain = explain_error_text(&text, None);
        assert!(rep_explain.matched, "{text}");
        for d in &rep_explain.diagnoses {
            assert!(!d.root_cause.contains("locked"), "{}", d.root_cause);
            commands.extend(d.suggested_commands.iter().cloned());
        }
        for cmd in commands.iter().filter(|c| c.starts_with("xcloom ")) {
            if let Err(e) = Cli::try_parse_from(command_argv(cmd)) {
                panic!("hint command `{cmd}` does not parse: {e}\n{text}");
            }
            assert_eq!(
                cmd.contains("ios-simulator"),
                simulator_alternative && cmd.starts_with("xcloom build"),
                "`{cmd}` for {platform:?} {channel:?}"
            );
        }
    }
}

#[test]
fn every_code_preflight_reports_is_recognised_by_explain() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../xcloom-pack/src/preflight");
    let mut codes = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).expect("read preflight dir") {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.ends_with(".rs") || name.contains("test") {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        for piece in src.split("code: \"").skip(1) {
            let code: String = piece.chars().take_while(|c| *c != '"').collect();
            if code.starts_with("ITMS-") || code.starts_with("XCLOOM-") {
                codes.insert(code);
            }
        }
    }
    assert!(codes.len() >= 20, "found only {codes:?}");
    for code in codes {
        let line = format!("[ERROR] {code}: finding reported by xcloom preflight");
        let rep = explain_error_text(&line, None);
        assert!(
            rep.matched,
            "explain has no entry for preflight code {code}"
        );
    }
}

fn non_test_crate_source_files() -> Vec<std::path::PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|e| e == "rs")
                && !p.file_name().unwrap().to_string_lossy().contains("test")
            {
                out.push(p);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&crates).unwrap().flatten() {
        let src = krate.path().join("src");
        if src.is_dir() {
            walk(&src, &mut files);
        }
    }
    files
}

/// `XCLOOM-<A>-<B>...` codes in the non-test source of every crate: each file with its
/// `#[cfg(test)]` items removed (see [`strip_cfg_test_items`]). Bare family prefixes such as
/// `XCLOOM-252` and `XCLOOM-DIRECT` are not codes on their own.
fn xcloom_codes_in_sources() -> BTreeSet<String> {
    let mut codes = BTreeSet::new();
    for f in non_test_crate_source_files() {
        let text = std::fs::read_to_string(&f).unwrap();
        let text = strip_cfg_test_items(&text);
        for piece in text.split("XCLOOM-").skip(1) {
            let code: String = piece
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '-')
                .collect();
            let code = code.trim_end_matches('-');
            if code.contains('-') {
                codes.insert(format!("XCLOOM-{code}"));
            }
        }
    }
    codes
}

#[test]
fn strip_cfg_test_items_preserves_production_code_in_real_workspace_files() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "xcloom-direct/src/direct_macos/clang_compile.rs",
            &[
                "fn path_is_under_root(",
                "pub(super) fn normalize_c_source_rel(",
                "pub(super) fn compute_c_file_cache_key_with_cas_roots_and_pods(",
            ],
            &[
                "fn compute_c_file_cache_key(",
                "fn compute_c_file_cache_key_with_pods(",
                "fn compute_c_file_cache_key_with_roots_and_pods(",
            ],
        ),
        (
            "xcloom-core/src/process_guard/watchdog.rs",
            &[
                "pub(super) fn resolve_process_watchdog_binary()",
                "pub struct ParentDeathWatchdog",
            ],
            &["fn spawn_locked_with_program_and_timeout("],
        ),
        (
            "xcloom-asc/src/keychain.rs",
            &[
                "pub custom_keychain_path: Option<PathBuf>,",
                "fn guard_keychain_path_in_tests(",
                "pub fn select_unimported_keychain_identity_error_for(",
            ],
            &[
                "fn select_unimported_keychain_identity_error(",
                "keychain_test.rs",
            ],
        ),
        (
            "xcloom-cas/src/store.rs",
            &[
                "struct L1IoContext",
                "fn materialize_payload(",
                "pub struct HybridCasStore",
                "pub async fn flush_uploads(",
            ],
            &[
                "read_hook: Arc<Mutex<Option<ReadHook>>>",
                "fn run_read_hook(&self, p: &Path)",
            ],
        ),
        (
            "xcloom-direct/src/direct_macos/hot.rs",
            &[
                "pub struct HotIndexAddition",
                "pub fn commit_hot_index_additions(",
                "XCLOOM-HOT-TESTABILITY",
            ],
            &["pub(crate) on_stage: Option<fn(&str, &CancelToken)>"],
        ),
    ];

    for &(rel, must_keep, must_drop) in cases {
        let path = crates.join(rel);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let stripped = strip_cfg_test_items(&raw);
        for needle in must_keep {
            assert!(
                stripped.contains(needle),
                "{rel}: stripped output lost production symbol `{needle}`"
            );
        }
        for needle in must_drop {
            assert!(
                !stripped.contains(needle),
                "{rel}: stripped output retained cfg(test) symbol `{needle}`"
            );
        }
    }

    // Across every non-test source file in the workspace, stripping `#[cfg(test)]` items must
    // preserve live-code delimiter balance and leave no live `#[cfg(test)]` attributes behind.
    fn check_live_delims_and_no_cfg_test(src: &str) -> Result<(), String> {
        let b = src.as_bytes();
        let mut delims: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < b.len() {
            if let Some(next) = skip_rust_non_code(src, i) {
                i = next;
                continue;
            }
            match b[i] {
                b'#' => {
                    if let Some((s, e, attr_end)) = try_parse_outer_attr(src, i) {
                        if is_cfg_test_attr(&src[s..e]) {
                            return Err(format!("leftover live attr: #[{}]", &src[s..e]));
                        }
                        i = attr_end;
                        continue;
                    }
                }
                b'{' | b'(' | b'[' => delims.push(b[i]),
                b'}' | b')' | b']' => {
                    let expected = match b[i] {
                        b'}' => b'{',
                        b')' => b'(',
                        _ => b'[',
                    };
                    if delims.pop() != Some(expected) {
                        return Err(format!("unmatched `{}` at byte {i}", b[i] as char));
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if !delims.is_empty() {
            return Err(format!(
                "unclosed delimiters at EOF: {:?}",
                delims.iter().map(|&c| c as char).collect::<Vec<_>>()
            ));
        }
        Ok(())
    }

    let files = non_test_crate_source_files();
    assert!(files.len() > 100, "expected >100 source files");
    for path in files {
        let raw = std::fs::read_to_string(&path).unwrap();
        let stripped = strip_cfg_test_items(&raw);
        if let Err(err) = check_live_delims_and_no_cfg_test(&stripped) {
            panic!("{}: {err}", path.display());
        }
    }
}

#[test]
fn new_xcloom_codes_rank_first_on_real_emitted_lines() {
    let cases = [
        (
            "XCLOOM-MODE-FLAG",
            "XCLOOM-MODE-FLAG: `--fresh-vm` applies only to remote builds (local builds run on this machine); pass `--remote` or omit `--fresh-vm`",
        ),
        (
            "XCLOOM-MODE-FLAG",
            "XCLOOM-MODE-FLAG: `--workspace-root` applies only to local builds (remote builds upload and resolve from `--repo`); pass `--local` or omit `--workspace-root`",
        ),
        (
            "XCLOOM-PREFLIGHT-NOT-SIMULATOR",
            "XCLOOM-PREFLIGHT-NOT-SIMULATOR: --simulator-precheck only applies to simulator builds; /tmp/App.app contains a device executable, so run the full preflight",
        ),
        (
            "XCLOOM-PREVIEW-PROFILE-REQUIRED",
            "XCLOOM-PREVIEW-PROFILE-REQUIRED: physical-device preview requires a Development or Ad Hoc .mobileprovision covering 'com.example.app.dev' (`--profile` or cached in ~/.cache/xcloom/provisioning)",
        ),
        (
            "XCLOOM-PREVIEW-PROFILE-EXPIRED",
            "XCLOOM-PREVIEW-PROFILE-EXPIRED: provisioning profile 'App Dev' (/tmp/App_Dev.mobileprovision) has expired; regenerate it with `xcloom provision --bundle-id com.example.app.dev --profile-type ios-app-development`",
        ),
        (
            "XCLOOM-PREVIEW-SIGNING-MISMATCH",
            "XCLOOM-PREVIEW-SIGNING-MISMATCH: explicit provisioning profile 'App Dev' (app-id 'ABCDE12345.com.example.app') does not cover bundle ID 'com.example.app.dev'",
        ),
        (
            "XCLOOM-PREVIEW-SIGNING-MISMATCH",
            "XCLOOM-PREVIEW-SIGNING-MISMATCH: cached signing certificate could not be paired with a Development provisioning profile for 'com.example.app.dev': certificate mismatch",
        ),
        (
            "XCLOOM-PREVIEW-SIGNING-REQUIRED",
            "XCLOOM-PREVIEW-SIGNING-REQUIRED: no Development/Ad-Hoc signing identity and provisioning profile found for 'com.example.app.dev'; run `xcloom sign import-keychain --team-id <TEAM_ID>` or `xcloom provision --bundle-id com.example.app.dev --profile-type ios-app-development`",
        ),
    ];

    for (expected_id, line) in cases {
        let rep = explain_error_text(line, None);
        assert!(rep.matched, "{expected_id}: did not match `{line}`");
        assert_eq!(
            rep.diagnoses[0].id,
            expected_id,
            "expected `{expected_id}` as diagnoses[0] for `{line}`, got: {:?}",
            rep.diagnoses
                .iter()
                .map(|d| (&d.id, d.priority))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn every_xcloom_code_in_the_sources_is_explainable() {
    let codes = xcloom_codes_in_sources();
    assert!(codes.len() >= 40, "found only {codes:?}");
    let missing: Vec<&String> = codes
        .iter()
        .filter(|code| {
            let line = format!("xcloom: error: {code}: reported by xcloom");
            !explain_error_text(&line, None).matched
        })
        .collect();
    assert!(missing.is_empty(), "explain has no entry for {missing:?}");
}

/// Snake_case codes the CLI raises: the first argument of `CliError::err(`,
/// `CliError::with_facts(`, `json_error_object(`, `failure_code: Some(`, report closures
/// `|m| ("code", m)`, `*_CODE: &str = "code"` constants in non-test sources of `xcloom-cli`, and
/// `SimError::err(` in `xcloom-sim`; every code `output::error_code` maps a typed error to; and
/// the codes of `xcloom_pack::PreflightInputError`. An argument that is a constant
/// (`CliError::err(BROWSER_SESSION_REQUIRED, ..)`) is resolved through the `const NAME: &str =
/// "code"` items of the crates the CLI reads codes from.
fn cli_error_codes_in_sources() -> BTreeSet<String> {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let p = entry.path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.is_dir() {
                if name != "tests" {
                    walk(&p, out);
                }
            } else if name.ends_with(".rs")
                && !name.ends_with("tests.rs")
                && !name.starts_with("tests_")
            {
                out.push(p);
            }
        }
    }
    fn sources(crate_dir: &str) -> Vec<String> {
        let mut files = Vec::new();
        walk(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(crate_dir)
                .join("src"),
            &mut files,
        );
        files
            .into_iter()
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect()
    }
    fn is_code_char(c: char) -> bool {
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'
    }
    /// The code a call argument names: a `"literal"`, or a constant path whose last segment
    /// is in `consts`.
    fn code_at(rest: &str, consts: &std::collections::BTreeMap<String, String>) -> Option<String> {
        let rest = rest.trim_start();
        if let Some(lit) = rest.strip_prefix('"') {
            let code: String = lit.chars().take_while(|c| is_code_char(*c)).collect();
            return (!code.is_empty() && lit[code.len()..].starts_with('"')).then_some(code);
        }
        let path: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
            .collect();
        consts.get(path.rsplit("::").next()?).cloned()
    }
    /// Every `"code"` literal and resolvable constant in `body`.
    fn codes_in_body(
        body: &str,
        consts: &std::collections::BTreeMap<String, String>,
        out: &mut BTreeSet<String>,
    ) {
        for piece in body.split('"').skip(1).step_by(2) {
            if !piece.is_empty() && piece.chars().all(is_code_char) && piece.contains('_') {
                out.insert(piece.to_string());
            }
        }
        for name in consts.keys() {
            if body.contains(name.as_str()) {
                out.insert(consts[name].clone());
            }
        }
    }
    let cli = sources("");
    let sim = sources("../xcloom-sim");
    let pack = sources("../xcloom-pack");
    let mut consts = std::collections::BTreeMap::new();
    for text in cli
        .iter()
        .chain(&sim)
        .chain(&pack)
        .chain(&sources("../xcloom-worker"))
        .chain(&sources("../xcloom-core"))
    {
        for piece in text.split("const ").skip(1) {
            let Some((name, rest)) = piece.split_once(": &str = \"") else {
                continue;
            };
            let Some((value, _)) = rest.split_once('"') else {
                continue;
            };
            let ident = name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if ident && !value.is_empty() && value.chars().all(is_code_char) {
                consts.insert(name.to_string(), value.to_string());
            }
        }
    }
    const SHAPES: &[&str] = &[
        "CliError::err(",
        "CliError::with_facts(",
        "json_error_object(",
        "failure_code: Some(",
        "|m| (",
        "_CODE: &str =",
    ];
    let mut codes = BTreeSet::new();
    for text in &cli {
        for shape in SHAPES {
            for piece in text.split(shape).skip(1) {
                codes.extend(code_at(piece, &consts));
            }
        }
    }
    for text in &pack {
        for piece in text.split("_CODE: &str =").skip(1) {
            codes.extend(code_at(piece, &consts));
        }
    }
    for text in &sim {
        for piece in text.split("SimError::err(").skip(1) {
            codes.extend(code_at(piece, &consts));
        }
    }
    // The typed errors `error_code` maps, and the codes `PreflightInputError::code` /
    // `TunnelWaitErrorKind::code` return.
    let output =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/output.rs"))
            .unwrap();
    let error_code_fn = output
        .split("pub(crate) fn error_code(")
        .nth(1)
        .and_then(|s| s.split("\n}\n").next())
        .expect("output::error_code");
    codes_in_body(error_code_fn, &consts, &mut codes);
    let preflight = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../xcloom-pack/src/preflight/mod.rs"),
    )
    .unwrap();
    let input_code_fn = preflight
        .split("impl PreflightInputError {")
        .nth(1)
        .and_then(|s| s.split("\n}\n").next())
        .expect("PreflightInputError::code");
    codes_in_body(input_code_fn, &consts, &mut codes);
    let wait_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../xcloom-sim/src/tunnel_room/wait.rs"),
    )
    .unwrap();
    let wait_code_fn = wait_src
        .split("impl TunnelWaitErrorKind {")
        .nth(1)
        .and_then(|s| s.split("\n}\n").next())
        .expect("TunnelWaitErrorKind::code");
    let mut wait_codes = BTreeSet::new();
    for piece in wait_code_fn.split('"').skip(1).step_by(2) {
        if !piece.is_empty() && piece.chars().all(is_code_char) {
            wait_codes.insert(piece.to_string());
        }
    }
    // Prove the `wait.rs` scanner itself is non-vacuous rather than shadowed by other files.
    let expected_wait_codes: BTreeSet<String> =
        ["interrupted", "invalid_arguments", "timeout", "usage_error"]
            .into_iter()
            .map(str::to_string)
            .collect();
    assert_eq!(
        wait_codes, expected_wait_codes,
        "TunnelWaitErrorKind::code scan drifted"
    );
    codes.extend(wait_codes);
    // The code local build failures are normalised to.
    codes.insert("build_failed".into());
    codes
}

#[test]
fn every_cli_error_code_is_explainable() {
    let codes = cli_error_codes_in_sources();
    for expected in [
        "upload_blocked",
        "not_equivalent",
        "sample_too_small",
        "merge_conflict",
        // Passed as constants or chosen in `error_code`, which the scan used to miss.
        "browser_session_required",
        "build_capacity_unavailable",
        "remote_cache_unreachable",
        "no_catalog_match",
        "invalid_config",
        "input_file_not_found",
        "project_not_found",
        // Domain-owned error codes moved into `xcloom-pack` and `xcloom-sim`.
        "signing_alignment_unavailable",
        "parity_preview_failed",
        "parity_incomplete",
        "usage_error",
        "invalid_arguments",
        "timeout",
        "interrupted",
    ] {
        assert!(
            codes.contains(expected),
            "scan missed {expected}: {codes:?}"
        );
    }
    let ids = |line: &str| -> Vec<String> {
        explain_error_text(line, None)
            .diagnoses
            .into_iter()
            .map(|d| d.id)
            .collect()
    };
    let missing: Vec<&String> = codes
        .iter()
        .filter(|code| {
            let summary = format!("xcloom: error [{code}]: reported by xcloom");
            let json = format!("  \"code\": \"{code}\",");
            !ids(&summary).contains(code) || !ids(&json).contains(code)
        })
        .collect();
    assert!(missing.is_empty(), "explain has no entry for {missing:?}");
}

/// Text output without `--json` prints only the message; the common failures are still
/// recognised from it, and a plain Swift type error stays outside the catalog with a note.
#[test]
fn human_messages_of_xcloom_failures_are_explained() {
    let cases = [
        (
            "xcloom: the upload would be blocked: 4 signing finding(s) in `upload_blockers`",
            "upload_blocked",
        ),
        (
            "xcloom: xcloom verify diff-ipa detected 2 mismatch(es)",
            "not_equivalent",
        ),
        (
            "xcloom: multiple booted simulators found (A (1), B (2)); pass an explicit `--udid <UUID>`",
            "ambiguous_booted_simulator",
        ),
        (
            "xcloom: --ref v1 is commit 0f1e2d3c4b5a, but HEAD is 1a2b3c4d5e6f. Builds read the checked-out working tree, so they can only record HEAD",
            "ref_not_checked_out",
        ),
        (
            "xcloom: --ref no-such-branch is not a commit in /work/app",
            "ref_not_checked_out",
        ),
        (
            "xcloom: the working tree differs from HEAD 1a2b3c4d5e6f in 1 path(s):",
            "dirty_working_tree",
        ),
    ];
    for (line, id) in cases {
        let rep = explain_error_text(line, None);
        assert!(
            rep.diagnoses.iter().any(|d| d.id == id),
            "{line}: {:?}",
            rep.diagnoses
        );
        assert!(rep.note.is_none());
    }
    let swift = explain_error_text(
        "Model.swift:4:9: error: cannot convert value of type 'String' to expected argument type 'Int'",
        None,
    );
    assert!(!swift.matched);
    assert!(swift
        .note
        .as_deref()
        .unwrap_or("")
        .contains("type mismatches"));
    // A generic code next to a specific cause reports only the cause.
    let rep = explain_error_text(
        "xcloom: error [runtime_error]: multiple booted simulators found (A (1), B (2))",
        None,
    );
    let ids: Vec<&str> = rep.diagnoses.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["ambiguous_booted_simulator"]);
}
