use super::*;
use std::sync::Mutex;

struct ScriptedBenchRunner {
    engine: String,
    fallback_reason: Option<String>,
    native_map: BTreeMap<String, Vec<f64>>,
    xcloom_map: BTreeMap<String, Vec<f64>>,
    hot_samples: Vec<f64>,
    calls: Mutex<Vec<String>>,
    cursors: Mutex<BTreeMap<String, usize>>,
}

impl ScriptedBenchRunner {
    fn next_val(&self, key: &str, map: &BTreeMap<String, Vec<f64>>) -> f64 {
        let mut cur = self.cursors.lock().unwrap();
        let idx = cur.entry(key.to_string()).or_insert(0);
        let vals = map.get(key).expect("missing scripted scenario timing");
        let v = vals[*idx % vals.len()];
        *idx += 1;
        v
    }
}

impl BenchRunner for ScriptedBenchRunner {
    fn collect_host_metadata(&self, _repo: &Path) -> BenchHostMetadata {
        BenchHostMetadata {
            model: "Mac15,14".into(),
            chip: "Apple M3 Ultra".into(),
            ram_gb: 192,
            macos_version: "26.6.2".into(),
            xcode_version: "Xcode 27.1 / Build version 17B100".into(),
            repo_commit: "abc1234".into(),
            xcloom_version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    fn detect_project_and_scheme(
        &self,
        _worktree: &Path,
        requested_scheme: Option<&str>,
    ) -> Result<BenchProjectTarget> {
        Ok(BenchProjectTarget {
            container_args: vec!["-project".into(), "Demo.xcodeproj".into()],
            scheme: requested_scheme.unwrap_or("Demo").to_string(),
        })
    }

    fn run_native_xcodebuild(&self, req: &NativeBuildInvocation) -> Result<StepTiming> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("native:{}", req.scenario_id));
        let key = format!("native:{}", req.scenario_id);
        Ok(StepTiming {
            wall_secs: self.next_val(&key, &self.native_map),
        })
    }

    fn run_xcloom_build(&self, req: &XcloomBuildInvocation) -> Result<XcloomBuildTiming> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("xcloom:{}", req.scenario_id));
        let key = format!("xcloom:{}", req.scenario_id);
        Ok(XcloomBuildTiming {
            wall_secs: self.next_val(&key, &self.xcloom_map),
            engine: self.engine.clone(),
            engine_fallback_reason: self.fallback_reason.clone(),
        })
    }

    fn run_xcloom_hot(&self, req: &XcloomHotInvocation) -> Result<StepTiming> {
        // Verify the isolated edit file received the harmless body-only marker.
        let body = fs::read_to_string(req.worktree.join(&req.edit_file)).unwrap();
        assert!(body.contains("__xcloomBenchMarker"));
        self.calls.lock().unwrap().push("xcloom:hot".into());
        let mut cur = self.cursors.lock().unwrap();
        let idx = cur.entry("hot".to_string()).or_insert(0);
        let v = self.hot_samples[*idx % self.hot_samples.len()];
        *idx += 1;
        Ok(StepTiming { wall_secs: v })
    }
}

fn make_sample_repo() -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("App")).unwrap();
    fs::create_dir_all(td.path().join("AppTests")).unwrap();
    fs::write(
        td.path().join("App/AppEntry.swift"),
        "@main struct DemoApp {}\n",
    )
    .unwrap();
    fs::write(
        td.path().join("App/OrderRow.swift"),
        "struct OrderRow { let title: String }\n",
    )
    .unwrap();
    fs::write(
        td.path().join("AppTests/OrderRowTests.swift"),
        "final class OrderRowTests {}\n",
    )
    .unwrap();
    td
}

#[test]
fn rounds_clamp_and_timing_stats_handle_odd_and_even_samples() {
    assert_eq!(clamp_bench_rounds(0), 1);
    assert_eq!(clamp_bench_rounds(2), 2);
    assert_eq!(clamp_bench_rounds(99), 5);

    let even = summarize_timings(&[2.40, 2.00]).unwrap();
    assert_eq!(even.median_secs, 2.20);
    assert_eq!(even.min_secs, 2.00);
    assert_eq!(even.max_secs, 2.40);

    let odd = summarize_timings(&[10.0, 2.0, 4.0]).unwrap();
    assert_eq!(odd.median_secs, 4.0);
    assert_eq!(odd.min_secs, 2.0);
    assert_eq!(odd.max_secs, 10.0);
}

#[test]
fn bench_direct_engine_aggregates_renders_markdown_and_never_mutates_user_repo() {
    let repo = make_sample_repo();
    let orig_order_row = fs::read_to_string(repo.path().join("App/OrderRow.swift")).unwrap();

    let runner = ScriptedBenchRunner {
        engine: "direct".into(),
        fallback_reason: None,
        native_map: BTreeMap::from([
            ("native:cold_wt1".into(), vec![22.0, 24.0]),
            ("native:no_change_wt1".into(), vec![2.4, 2.6]),
            ("native:new_worktree_wt2".into(), vec![22.5, 23.5]),
            ("native:one_line_edit_wt2".into(), vec![3.8, 4.2]),
        ]),
        xcloom_map: BTreeMap::from([
            ("xcloom:cold_wt1".into(), vec![25.0, 27.0]),
            ("xcloom:no_change_wt1".into(), vec![0.05, 0.07]),
            ("xcloom:new_worktree_wt2".into(), vec![0.24, 0.26]),
            ("xcloom:one_line_edit_wt2".into(), vec![0.95, 1.05]),
        ]),
        hot_samples: vec![0.36, 0.40],
        calls: Mutex::new(Vec::new()),
        cursors: Mutex::new(BTreeMap::new()),
    };

    let args = BenchArgs {
        repo: repo.path().to_path_buf(),
        scheme: Some("Demo".into()),
        edit_file: None,
        rounds: 2,
        platform: "ios-simulator".into(),
        markdown: true,
        json: false,
    };
    let rep = run_bench_with_runner(&args, &runner).unwrap();
    assert!(rep.ok);
    assert_eq!(rep.rounds, 2);
    // Round 1 (odd) runs native before xcloom; Round 2 (even) alternates to xcloom before native.
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(calls.first().map(String::as_str), Some("native:cold_wt1"));
    assert_eq!(calls.get(9).map(String::as_str), Some("xcloom:cold_wt1"));
    assert_eq!(calls.get(14).map(String::as_str), Some("native:cold_wt1"));
    assert_eq!(rep.edit_file, PathBuf::from("App/OrderRow.swift"));
    assert_eq!(rep.xcloom_engine, "direct");
    assert!(rep.engine_fallback_reason.is_none());
    assert!(rep.hot_benchmarked);
    assert_eq!(rep.scenarios.len(), 5);

    let wt2 = rep
        .scenarios
        .iter()
        .find(|s| s.id == "new_worktree_wt2")
        .unwrap();
    assert_eq!(wt2.native.as_ref().unwrap().median_secs, 23.0);
    assert_eq!(wt2.xcloom.as_ref().unwrap().median_secs, 0.25);
    assert_eq!(wt2.speedup, Some(92.0));

    let md = render_bench_markdown(&rep);
    assert!(md.contains("Mac15,14"));
    assert!(md.contains("`92.00x`"));
    assert!(md.contains("`22.50-23.50 s`"));
    assert!(md.contains("1-line edit live patch (xcloom hot)"));

    // Verify JSON round-trip and zero mutation of the user's original repo!
    let json_str = serde_json::to_string_pretty(&rep).unwrap();
    let parsed: BenchReport = serde_json::from_str(&json_str).unwrap();
    assert_eq!(parsed, rep);
    assert_eq!(
        fs::read_to_string(repo.path().join("App/OrderRow.swift")).unwrap(),
        orig_order_row,
        "xcloom bench must NEVER mutate the user's repository"
    );
}

#[test]
fn bench_reports_honest_fallback_reason_and_skips_hot_when_not_direct() {
    let repo = make_sample_repo();
    let runner = ScriptedBenchRunner {
        engine: "xcodebuild".into(),
        fallback_reason: Some("unsupported Run Script build phase".into()),
        native_map: BTreeMap::from([
            ("native:cold_wt1".into(), vec![10.0]),
            ("native:no_change_wt1".into(), vec![2.0]),
            ("native:new_worktree_wt2".into(), vec![10.0]),
            ("native:one_line_edit_wt2".into(), vec![3.0]),
        ]),
        xcloom_map: BTreeMap::from([
            ("xcloom:cold_wt1".into(), vec![10.2]),
            ("xcloom:no_change_wt1".into(), vec![1.9]),
            ("xcloom:new_worktree_wt2".into(), vec![4.0]),
            ("xcloom:one_line_edit_wt2".into(), vec![2.9]),
        ]),
        hot_samples: vec![0.4],
        calls: Mutex::new(Vec::new()),
        cursors: Mutex::new(BTreeMap::new()),
    };

    let args = BenchArgs {
        repo: repo.path().to_path_buf(),
        scheme: None,
        edit_file: Some(PathBuf::from("App/OrderRow.swift")),
        rounds: 1,
        platform: "ios-simulator".into(),
        markdown: true,
        json: false,
    };
    let rep = run_bench_with_runner(&args, &runner).unwrap();
    assert_eq!(rep.xcloom_engine, "xcodebuild");
    assert_eq!(
        rep.engine_fallback_reason.as_deref(),
        Some("unsupported Run Script build phase")
    );
    assert!(!rep.hot_benchmarked);
    assert_eq!(rep.scenarios.len(), 4);
    assert!(!runner.calls.lock().unwrap().contains(&"xcloom:hot".into()));

    let md = render_bench_markdown(&rep);
    assert!(md.contains("unsupported Run Script build phase"));
    assert!(md.contains("`xcloom hot` skipped"));
}

#[test]
fn auto_select_prefers_compiled_target_swift_file_over_uncompiled_alphabetical_first() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("App/Account")).unwrap();
    fs::create_dir_all(root.join("App/Orders")).unwrap();
    fs::create_dir_all(root.join("Demo.xcodeproj")).unwrap();
    // Alphabetically earlier, but NOT part of the iOS target's PBXSourcesBuildPhase.
    fs::write(
        root.join("App/Account/AccountView.swift"),
        "import SwiftUI\nstruct AccountView {}\n",
    )
    .unwrap();
    fs::write(
        root.join("App/Orders/OrderRow.swift"),
        "import SwiftUI\nstruct OrderRow {}\n",
    )
    .unwrap();
    fs::write(
            root.join("Demo.xcodeproj/project.pbxproj"),
            r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objectVersion = 56;
  objects = {
    100000000000000000000001 = { isa = PBXBuildFile; fileRef = 100000000000000000000002; };
    100000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "App/Orders/OrderRow.swift"; sourceTree = SOURCE_ROOT; };
    100000000000000000000003 = { isa = PBXSourcesBuildPhase; files = ( 100000000000000000000001, ); };
    100000000000000000000004 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 100000000000000000000005;
      buildPhases = ( 100000000000000000000003, );
      name = Demo;
      productName = Demo;
      productType = "com.apple.product-type.application";
    };
    100000000000000000000005 = { isa = XCConfigurationList; buildConfigurations = ( 100000000000000000000006, ); defaultConfigurationName = Debug; };
    100000000000000000000006 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = "dev.xcloom.demo"; PRODUCT_NAME = Demo; }; name = Debug; };
    100000000000000000000007 = { isa = PBXGroup; children = ( 100000000000000000000002, ); sourceTree = "<group>"; };
    100000000000000000000008 = { isa = PBXProject; buildConfigurationList = 100000000000000000000005; mainGroup = 100000000000000000000007; targets = ( 100000000000000000000004, ); };
  };
  rootObject = 100000000000000000000008;
}
"#,
        )
        .unwrap();

    let chosen = auto_select_editable_swift_file_for_target(
        root,
        &["-project".into(), "Demo.xcodeproj".into()],
        "Demo",
        "ios-simulator",
    )
    .unwrap();
    assert_eq!(chosen, PathBuf::from("App/Orders/OrderRow.swift"));
}

#[test]
fn bench_preflight_returns_typed_errors_and_never_leaks_temp_probe_worktree() {
    let td = tempfile::tempdir().unwrap();
    let runner = SystemBenchRunner::current_exe().unwrap();

    let missing = td.path().join("does-not-exist");
    let missing_err = run_bench_with_runner(
        &BenchArgs {
            repo: missing,
            scheme: None,
            edit_file: None,
            rounds: 1,
            platform: "ios-simulator".into(),
            markdown: false,
            json: true,
        },
        &runner,
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&missing_err), "repo_not_found");
    assert!(missing_err.to_string().contains("--repo"));

    let file_path = td.path().join("file.txt");
    fs::write(&file_path, "nope").unwrap();
    let file_err = run_bench_with_runner(
        &BenchArgs {
            repo: file_path,
            scheme: None,
            edit_file: None,
            rounds: 1,
            platform: "ios-simulator".into(),
            markdown: false,
            json: true,
        },
        &runner,
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&file_err), "invalid_repo");

    let empty_dir = td.path().join("empty_non_xcode");
    fs::create_dir_all(&empty_dir).unwrap();
    let plat_err = run_bench_with_runner(
        &BenchArgs {
            repo: empty_dir.clone(),
            scheme: None,
            edit_file: None,
            rounds: 1,
            platform: "android".into(),
            markdown: false,
            json: true,
        },
        &runner,
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&plat_err), "invalid_platform");

    if Path::new("/usr/bin/xcodebuild").is_file() {
        let empty_err = run_bench_with_runner(
            &BenchArgs {
                repo: empty_dir.clone(),
                scheme: None,
                edit_file: None,
                rounds: 1,
                platform: "ios-simulator".into(),
                markdown: false,
                json: true,
            },
            &runner,
        )
        .unwrap_err();
        let msg = empty_err.to_string();
        assert_eq!(crate::output::error_code(&empty_err), "project_not_found");
        assert!(
            !msg.contains("probe-wt") && !msg.contains("xcloom-bench-"),
            "bench error must reference user repo, not internal temp probe worktree: {msg}"
        );
        assert!(
            msg.contains("--repo") && msg.contains("empty_non_xcode"),
            "bench error must name user repo and remediation: {msg}"
        );
    }
}

#[test]
fn bench_child_env_restores_login_names_and_inherits_nothing_else() {
    let state = Path::new("/sandbox/state");
    let env = bench_child_env(
        state,
        Some("dev"),
        Some(" /Applications/Xcode.app/Contents/Developer "),
    );
    let get = |k: &str| {
        env.iter()
            .find(|(name, _)| *name == k)
            .map(|(_, v)| v.to_string_lossy().into_owned())
    };
    assert_eq!(get("USER").as_deref(), Some("dev"));
    assert_eq!(get("LOGNAME").as_deref(), Some("dev"));
    assert_eq!(get("HOME").as_deref(), Some("/sandbox/state/home"));
    assert_eq!(
        get("DEVELOPER_DIR").as_deref(),
        Some("/Applications/Xcode.app/Contents/Developer")
    );
    let names: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        names,
        [
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "XCLOOM_NO_GLOBAL_CAS",
            "XCLOOM_LOCAL_CACHE_DIR",
            "USER",
            "LOGNAME",
            "DEVELOPER_DIR"
        ]
    );
    let bare = bench_child_env(state, None, Some(""));
    assert!(bare
        .iter()
        .all(|(k, _)| !matches!(*k, "USER" | "LOGNAME" | "DEVELOPER_DIR")));
}

#[test]
fn scrubbed_child_sees_the_passwd_login_name_and_none_of_the_callers_variables() {
    // A real child: `cargo test` sets CARGO_PKG_NAME (and the host has its own secrets); the
    // child must see neither, and must see USER/LOGNAME from the passwd database.
    let td = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("/usr/bin/env");
    scrub_command_env(&mut cmd, td.path()).unwrap();
    let out = cmd.output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let vars: BTreeMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
    let login = xcloom_core::config::real_os_user_name().expect("passwd entry for this uid");
    assert_eq!(vars.get("USER"), Some(&login.as_str()), "{text}");
    assert_eq!(vars.get("LOGNAME"), Some(&login.as_str()), "{text}");
    assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
    for name in vars.keys() {
        assert!(
            matches!(
                *name,
                "PATH"
                    | "HOME"
                    | "TMPDIR"
                    | "LANG"
                    | "USER"
                    | "LOGNAME"
                    | "DEVELOPER_DIR"
                    | "XCLOOM_NO_GLOBAL_CAS"
                    | "XCLOOM_LOCAL_CACHE_DIR"
                    | "__CF_USER_TEXT_ENCODING"
            ),
            "unexpected variable {name} reached the benchmark child:\n{text}"
        );
    }
}

#[test]
fn bench_worktree_project_is_generated_by_the_build_generator() {
    // The mechanism `xcloom build` uses: `.xcloom.json` `project_generator`, then the stamp
    // makes the second call a no-op.
    let td = tempfile::tempdir().unwrap();
    let wt = td.path();
    fs::write(
        wt.join(".xcloom.json"),
        r#"{"project_generator": "/bin/sh gen.sh", "project": "Demo.xcodeproj", "scheme": "Demo"}"#,
    )
    .unwrap();
    fs::write(wt.join("project.yml"), "name: Demo\n").unwrap();
    fs::write(
            wt.join("gen.sh"),
            "mkdir -p Demo.xcodeproj\necho '// generated' > Demo.xcodeproj/project.pbxproj\necho run >> gen-runs.log\n",
        )
        .unwrap();
    assert!(crate::project_detect::find_container(wt).is_none());
    let fake_dev = td.path().join("Xcode.app/Contents/Developer");
    prepare_bench_worktree(wt, Some(&fake_dev)).unwrap();
    let found = crate::project_detect::find_container(wt).expect("generated project");
    assert!(found.path.ends_with("Demo.xcodeproj"), "{:?}", found.path);
    prepare_bench_worktree(wt, Some(&fake_dev)).unwrap();
    assert_eq!(
        fs::read_to_string(wt.join("gen-runs.log")).unwrap(),
        "run\n"
    );
}

/// Like `xcloom bench`'s own detection: finds a project only where one exists on disk.
struct DiskDetectRunner {
    prepared: Mutex<Vec<PathBuf>>,
}

impl BenchRunner for DiskDetectRunner {
    fn prepare_project(&self, worktree: &Path) -> Result<()> {
        self.prepared.lock().unwrap().push(worktree.to_path_buf());
        Ok(())
    }
    fn collect_host_metadata(&self, _repo: &Path) -> BenchHostMetadata {
        BenchHostMetadata {
            model: "Mac15,14".into(),
            chip: "Apple M3 Ultra".into(),
            ram_gb: 192,
            macos_version: "26.6.2".into(),
            xcode_version: "Xcode 27.2".into(),
            repo_commit: "abc1234".into(),
            xcloom_version: env!("CARGO_PKG_VERSION").into(),
        }
    }
    fn detect_project_and_scheme(
        &self,
        worktree: &Path,
        _requested_scheme: Option<&str>,
    ) -> Result<BenchProjectTarget> {
        match crate::project_detect::find_container(worktree) {
            Some(_) => bail!(
                "scheme 'Nope' not found in {}/Demo.xcodeproj",
                worktree.display()
            ),
            None => bail!(
                "no .xcworkspace, .xcodeproj, or Package.swift found in {} (or ios/)",
                worktree.display()
            ),
        }
    }
    fn run_native_xcodebuild(&self, _req: &NativeBuildInvocation) -> Result<StepTiming> {
        unreachable!("detection fails first")
    }
    fn run_xcloom_build(&self, _req: &XcloomBuildInvocation) -> Result<XcloomBuildTiming> {
        unreachable!("detection fails first")
    }
    fn run_xcloom_hot(&self, _req: &XcloomHotInvocation) -> Result<StepTiming> {
        unreachable!("detection fails first")
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new(resolve_git_bin())
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn bench_args(repo: &Path) -> BenchArgs {
    BenchArgs {
        repo: repo.to_path_buf(),
        scheme: None,
        edit_file: None,
        rounds: 1,
        platform: "ios-simulator".into(),
        markdown: false,
        json: true,
    }
}

#[test]
fn ignored_generated_project_error_names_the_repo_and_the_generator_setting() {
    // XcodeGen layout: project.yml committed, the generated .xcodeproj only on disk.
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap().join("Showcase");
    fs::create_dir_all(repo.join("Demo.xcodeproj")).unwrap();
    fs::write(repo.join("Demo.xcodeproj/project.pbxproj"), "{}").unwrap();
    fs::write(repo.join("project.yml"), "name: Demo\n").unwrap();
    fs::write(repo.join(".gitignore"), "Demo.xcodeproj/\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "init"]);

    let runner = DiskDetectRunner {
        prepared: Mutex::new(Vec::new()),
    };
    let err = run_bench_with_runner(&bench_args(&repo), &runner).unwrap_err();
    let msg = err.to_string();
    assert_eq!(
        crate::output::error_code(&err),
        "project_not_found",
        "{msg}"
    );
    assert!(msg.contains(&format!("'{}'", repo.display())), "{msg}");
    assert!(msg.contains("Demo.xcodeproj is not committed"), "{msg}");
    assert!(
        msg.contains(r#""project_generator": "xcodegen generate""#),
        "{msg}"
    );
    assert!(
        !msg.contains("probe-wt") && !msg.contains("xcloom-bench-"),
        "{msg}"
    );
    // The project was prepared in the checkout before detection ran.
    let prepared = runner.prepared.lock().unwrap().clone();
    assert_eq!(prepared.len(), 1);
    assert!(prepared[0].ends_with("probe-wt"), "{prepared:?}");
}

#[test]
fn scheme_error_shows_repo_paths_instead_of_the_temporary_checkout() {
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap().join("Committed");
    fs::create_dir_all(repo.join("Demo.xcodeproj")).unwrap();
    fs::write(repo.join("Demo.xcodeproj/project.pbxproj"), "{}").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "init"]);
    let runner = DiskDetectRunner {
        prepared: Mutex::new(Vec::new()),
    };
    let err = run_bench_with_runner(&bench_args(&repo), &runner).unwrap_err();
    let msg = err.to_string();
    assert_eq!(
        crate::output::error_code(&err),
        "bench_project_detection_failed",
        "{msg}"
    );
    assert!(
        msg.contains(&format!("{}/Demo.xcodeproj", repo.display())),
        "{msg}"
    );
    assert!(msg.contains("--scheme"), "{msg}");
    assert!(
        !msg.contains("probe-wt") && !msg.contains("xcloom-bench-"),
        "{msg}"
    );
}

#[test]
fn step_failures_keep_a_code_name_the_repo_and_give_one_next_step() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("round-1/xcloom-wt1")).unwrap();
    let repo = Path::new("/Users/dev/Showcase");
    let raw = anyhow::anyhow!(
        "xcloom build failed in scenario 'cold_wt1' (exit 1): {}/App/View.swift:3: error: x",
        root.join("round-1/xcloom-wt1").display()
    );
    let err = relabel_bench_error(
        bench_step_error(
            raw,
            "run `xcloom build --local --repo /Users/dev/Showcase` to see the full output",
        ),
        root,
        repo,
    );
    let msg = err.to_string();
    assert_eq!(crate::output::error_code(&err), "build_failed");
    assert!(
        msg.contains("/Users/dev/Showcase/App/View.swift:3"),
        "{msg}"
    );
    assert!(!msg.contains(&root.to_string_lossy().into_owned()), "{msg}");
    assert_eq!(msg.matches("next: ").count(), 1, "{msg}");
}

fn one_round_direct_runner() -> ScriptedBenchRunner {
    // Timings of the audit's single-round run on bench-showcase (load 3.81).
    ScriptedBenchRunner {
        engine: "direct".into(),
        fallback_reason: None,
        native_map: BTreeMap::from([
            ("native:cold_wt1".into(), vec![7.79]),
            ("native:no_change_wt1".into(), vec![1.12]),
            ("native:new_worktree_wt2".into(), vec![4.61]),
            ("native:one_line_edit_wt2".into(), vec![2.09]),
        ]),
        xcloom_map: BTreeMap::from([
            ("xcloom:cold_wt1".into(), vec![5.20]),
            ("xcloom:no_change_wt1".into(), vec![0.04]),
            ("xcloom:new_worktree_wt2".into(), vec![2.22]),
            ("xcloom:one_line_edit_wt2".into(), vec![2.68]),
        ]),
        hot_samples: vec![0.46],
        calls: Mutex::new(Vec::new()),
        cursors: Mutex::new(BTreeMap::new()),
    }
}

fn one_round_args(repo: &Path) -> BenchArgs {
    BenchArgs {
        repo: repo.to_path_buf(),
        scheme: None,
        edit_file: Some(PathBuf::from("App/OrderRow.swift")),
        rounds: 1,
        platform: "ios-simulator".into(),
        markdown: false,
        json: false,
    }
}

#[test]
fn bench_reports_every_finished_build_as_it_happens() {
    // Before the fix `xcloom bench` printed nothing until the whole report was ready (27 s of
    // silence in the audit's run).
    let repo = make_sample_repo();
    let runner = one_round_direct_runner();
    let events = Mutex::new(Vec::new());
    let rep = run_bench_with_progress(&one_round_args(repo.path()), &runner, &|e| {
        // Each step is reported after the runner returned it and before the next one ran.
        let calls_so_far = runner.calls.lock().unwrap().len();
        events
            .lock()
            .unwrap()
            .push((calls_so_far, render_bench_event(&e)));
    })
    .unwrap();
    let events = events.into_inner().unwrap();
    assert_eq!(
        events[0].1,
        "xcloom bench: timing Demo (ios-simulator, 1 round) with xcodebuild and xcloom in temporary copies of the repository"
    );
    assert_eq!(
        events[0].0, 0,
        "the start line comes before the first build"
    );
    let steps: Vec<&str> = events[1..].iter().map(|(_, l)| l.as_str()).collect();
    assert_eq!(
        steps,
        vec![
            "  xcodebuild  Cold, empty cache (wt1)                 7.79s",
            "  xcodebuild  No-change rebuild (wt1)                 1.12s",
            "  xcodebuild  First build, new worktree (wt2)         4.61s",
            "  xcodebuild  1-line Swift edit (wt2)                 2.09s",
            "  xcloom      Cold, empty cache (wt1)                 5.20s",
            "  xcloom      No-change rebuild (wt1)                 0.04s",
            "  xcloom      First build, new worktree (wt2)         2.22s",
            "  xcloom      1-line Swift edit (wt2)                 2.68s",
            "  xcloom      1-line edit live patch (xcloom hot)     0.46s",
        ]
    );
    for (i, (calls, _)) in events[1..].iter().enumerate() {
        assert_eq!(*calls, i + 1, "step {i} reported right after it ran");
    }
    assert!(rep.hot_benchmarked);
}

#[test]
fn step_lines_name_the_round_only_when_there_are_several() {
    assert_eq!(
        render_bench_step(2, 3, BenchSide::Xcloom, "No-change rebuild (wt1)", 0.05),
        "  round 2/3  xcloom      No-change rebuild (wt1)                 0.05s"
    );
    assert_eq!(
        render_bench_started("App", "macos", 2),
        "xcloom bench: timing App (macos, 2 rounds) with xcodebuild and xcloom in temporary copies of the repository"
    );
}

#[test]
fn terminal_report_for_one_round_has_no_ranges_and_ends_with_a_measured_summary() {
    let repo = make_sample_repo();
    let rep =
        run_bench_with_runner(&one_round_args(repo.path()), &one_round_direct_runner()).unwrap();
    let out = render_bench_terminal(&rep);
    assert!(!out.contains("(7.79-7.79s)"), "{out}");
    for row in out.lines().filter(|l| l.contains(" native=")) {
        let timings = &row[row.find(" native=").unwrap()..];
        assert!(!timings.contains('('), "one sample has no range: {row}");
    }
    assert!(
        out.contains("  Cold, empty cache (wt1)              native=7.79s                xcloom=5.20s                speedup=1.50x"),
        "{out}"
    );
    assert_eq!(
        out.lines().last(),
        Some("summary (xcodebuild -> xcloom): cold build 7.79s -> 5.20s (1.50x), 1-line edit 2.09s -> 2.68s (0.78x), xcloom hot patch 0.46s")
    );
}

#[test]
fn terminal_report_keeps_ranges_for_several_rounds_and_summary_skips_unmeasured_rows() {
    let mut rep = run_bench_with_runner(
        &one_round_args(make_sample_repo().path()),
        &one_round_direct_runner(),
    )
    .unwrap();
    let cold = rep
        .scenarios
        .iter_mut()
        .find(|s| s.id == "cold_wt1")
        .unwrap();
    cold.native = summarize_timings(&[7.5, 8.1, 7.79]);
    assert!(render_bench_terminal(&rep).contains("native=7.79s (7.50-8.10s)"));

    rep.scenarios
        .retain(|s| s.id != "hot_patch_wt2" && s.id != "one_line_edit_wt2");
    assert_eq!(
        bench_summary_line(&rep).as_deref(),
        Some("summary (xcodebuild -> xcloom): cold build 7.79s -> 5.20s (1.50x)")
    );
    rep.scenarios.clear();
    assert_eq!(bench_summary_line(&rep), None);
}

#[test]
fn markdown_command_repeats_the_options_that_change_the_run() {
    let mut args = one_round_args(Path::new("."));
    args.edit_file = None;
    assert_eq!(
        bench_markdown_command(&args),
        "xcloom bench --markdown --rounds 1"
    );
    args.rounds = 2;
    assert_eq!(bench_markdown_command(&args), "xcloom bench --markdown");
    let args = BenchArgs {
        repo: PathBuf::from("apps/My App"),
        scheme: Some("Demo".into()),
        edit_file: Some(PathBuf::from("App/Row.swift")),
        rounds: 9,
        platform: "macos".into(),
        markdown: false,
        json: false,
    };
    assert_eq!(
        bench_markdown_command(&args),
        "xcloom bench --markdown --repo 'apps/My App' --scheme Demo --edit-file App/Row.swift --rounds 5 --platform macos"
    );
}
