use super::*;
use crate::Cli;
use clap::Parser;
use std::fs;
use tempfile::TempDir;

fn make_rn_repo(root: &Path) {
    fs::create_dir_all(root.join("ios")).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"sample-rn","dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
    )
    .unwrap();
    fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    fs::write(root.join("ios/Podfile"), "platform :ios, '18.0'\n").unwrap();
    fs::write(root.join("ios/Podfile.lock"), "PODS:\n  - React (0.79.0)\n").unwrap();
}

#[test]
fn cli_parses_all_frameworks_subcommands() {
    for argv in [
        &[
            "xcloom",
            "frameworks",
            "detect",
            "--repo",
            "/tmp/r",
            "--json",
        ][..],
        &["xcloom", "frameworks", "env", "--repo", "/tmp/r", "--json"][..],
        &[
            "xcloom",
            "frameworks",
            "prepare",
            "--repo",
            "/tmp/r",
            "--dry-run",
            "--untrusted-pr",
            "--timeout-secs",
            "120",
            "--json",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "prepare",
            "--repo",
            "/tmp/r",
            "--allow-repo-shell-hooks",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "snapshot",
            "capture",
            "--kind",
            "pods",
            "--lockfile",
            "/tmp/Podfile.lock",
            "--source",
            "/tmp/Pods",
            "--env-tag",
            "ios-xcode26",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "snapshot",
            "capture",
            "--kind",
            "pods",
            "--repo",
            "/tmp/r",
            "--lockfile",
            "/tmp/r/ios/Podfile.lock",
            "--source",
            "/tmp/r/ios/Pods",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "snapshot",
            "restore",
            "--kind",
            "node_modules",
            "--repo",
            "/tmp",
            "--lockfile",
            "/tmp/pnpm-lock.yaml",
            "--target",
            "/tmp/node_modules",
            "--env-tag",
            "node22",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "snapshot",
            "restore",
            "--kind",
            "node_modules",
            "--repo",
            "/tmp",
            "--lockfile",
            "/tmp/pnpm-lock.yaml",
            "--target",
            "/tmp/node_modules",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "snapshot",
            "verify",
            "--dir",
            "/tmp/Pods",
            "--lockfile",
            "/tmp/Podfile.lock",
            "--store",
            "/tmp/store",
        ][..],
        &[
            "xcloom",
            "frameworks",
            "snapshot",
            "gc",
            "--max-bytes",
            "1024",
        ][..],
    ] {
        Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
    }
}

#[tokio::test]
async fn mcp_frameworks_detect_env_prepare_dry_run_and_snapshot_lifecycle() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("rn-app");
    make_rn_repo(&repo);

    // 1. detect
    let detected: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "detect",
            "repo_dir": repo,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(detected["ok"], true);
    assert_eq!(detected["framework"], "react_native");
    assert_eq!(detected["detection"]["js_package_manager"], "pnpm");
    assert!(
        detected["detection"]["missing_prerequisites"]
            .as_array()
            .unwrap()
            .len()
            >= 2
    );

    // 2. env
    let env_rep: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "env",
            "repo_dir": repo,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(env_rep["ok"], true);
    assert_eq!(env_rep["framework"], "react_native");
    assert!(env_rep["env"]["vars"]["PATH"].is_string());
    assert_eq!(env_rep["env"]["vars"]["LANG"], "en_US.UTF-8");

    // 3. prepare --dry-run
    let prep_rep: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "prepare",
            "repo_dir": repo,
            "dry_run": true,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(prep_rep["ok"], true);
    assert_eq!(prep_rep["status"], "dry_run");
    assert_eq!(prep_rep["dry_run"], true);
    let steps = prep_rep["plan"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0]["program"], "pnpm");
    assert_eq!(steps[1]["program"], "pod");

    // 4. snapshot capture -> restore -> verify -> tamper -> verify(false) -> gc
    let store_dir = td.path().join("snap-store");
    let src_pods = td.path().join("src-pods");
    fs::create_dir_all(src_pods.join("React")).unwrap();
    fs::write(src_pods.join("React/React.h"), "// react header\n").unwrap();
    fs::write(
        src_pods.join("Manifest.lock"),
        "PODS:\n  - React (0.79.0)\n",
    )
    .unwrap();
    let lockfile = repo.join("ios/Podfile.lock");

    let cap: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_capture",
            "store": store_dir,
            "kind": "pods",
            "lockfile": lockfile,
            "source": src_pods,
            "env_tag": "ios-xcode26.4",
            "display_path": "ios/Podfile.lock",
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cap["ok"], true);
    assert_eq!(cap["outcome"]["file_count"], 2);

    let restored_pods = repo.join("ios/Pods");
    let rest: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_restore",
            "store": store_dir,
            "kind": "pods",
            "repo_dir": repo,
            "lockfile": lockfile,
            "target": restored_pods,
            "env_tag": "ios-xcode26.4",
            "display_path": "ios/Podfile.lock",
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rest["ok"], true);
    assert_eq!(rest["hit"], true);
    assert!(restored_pods.join("React/React.h").is_file());

    let ver_ok: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_verify",
            "dir": restored_pods,
            "lockfile": lockfile,
            "store": store_dir,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ver_ok["ok"], true);
    assert_eq!(ver_ok["valid"], true);
    assert_eq!(ver_ok["stamp"]["lockfile_path"], "ios/Podfile.lock");
    assert!(ver_ok["stamp"]["tree_digest"].is_string());
    assert!(ver_ok["stamp"]["canonical_target_path"].is_string());

    // Tamper with a restored file -> verify must report ok=false and valid=false.
    fs::write(restored_pods.join("React/React.h"), "// modified\n").unwrap();
    let ver_bad: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_verify",
            "dir": restored_pods,
            "lockfile": lockfile,
            "store": store_dir,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ver_bad["ok"], false);
    assert_eq!(ver_bad["valid"], false);
    assert!(ver_bad["stamp"].is_null());

    // GC with max_bytes=0 evicts the stored snapshot.
    let gc: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_gc",
            "store": store_dir,
            "max_bytes": 0,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(gc["ok"], true);
    assert_eq!(gc["report"]["remaining_snapshots"], 0);
    assert_eq!(gc["report"]["evicted_keys"].as_array().unwrap().len(), 1);

    // Unknown action fails cleanly.
    let err = run_mcp_frameworks(&json!({"action": "bogus"}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unknown action"));
}

#[test]
fn p0_04_1_mcp_frameworks_annotations_are_destructive_and_open_world() {
    let tools = crate::mcp_server::mcp_tools_schema();
    let fw = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xcloom_frameworks")
        .expect("xcloom_frameworks tool must be registered in MCP schema");
    assert_eq!(fw["annotations"]["destructiveHint"], true);
    assert_eq!(fw["annotations"]["openWorldHint"], true);
    assert_eq!(fw["annotations"]["readOnlyHint"], false);
}

#[tokio::test]
async fn p0_04_1_mcp_prepare_refuses_untrusted_podfile_by_default() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("rn-app");
    make_rn_repo(&repo);

    // Without allow_repo_shell_hooks=true, MCP prepare MUST refuse Podfile execution.
    let err = run_mcp_frameworks(&json!({
        "action": "prepare",
        "repo_dir": repo,
        "dry_run": false,
    }))
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("refused by trust policy"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn p0_04_2_and_04_3_and_04_4_mcp_and_cli_security_guards() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("rn-app");
    make_rn_repo(&repo);
    let store_dir = td.path().join("snap-store");
    let lockfile = repo.join("ios/Podfile.lock");

    let src_pods = td.path().join("src-pods");
    fs::create_dir_all(src_pods.join("React")).unwrap();
    fs::write(src_pods.join("React/React.h"), "// react header\n").unwrap();
    fs::write(
        src_pods.join("Manifest.lock"),
        "PODS:\n  - React (0.79.0)\n",
    )
    .unwrap();

    // Untrusted PR builds may neither read nor write the snapshot store via MCP.
    for bad_req in [
        json!({
            "action": "snapshot_capture",
            "store": store_dir,
            "untrusted_pr": true,
            "kind": "pods",
            "lockfile": lockfile,
            "source": src_pods,
            "env_tag": "ios-xcode26.4",
        }),
        json!({
            "action": "snapshot_restore",
            "store": store_dir,
            "untrusted_pr": true,
            "kind": "pods",
            "repo_dir": repo,
            "lockfile": lockfile,
            "target": repo.join("ios/Pods"),
            "env_tag": "ios-xcode26.4",
        }),
        json!({
            "action": "snapshot_verify",
            "store": store_dir,
            "untrusted_pr": true,
            "dir": repo.join("ios/Pods"),
            "lockfile": lockfile,
        }),
        json!({
            "action": "snapshot_gc",
            "store": store_dir,
            "untrusted_pr": true,
            "max_bytes": 0,
        }),
    ] {
        let err_untrusted = run_mcp_frameworks(&bad_req).await.unwrap_err();
        assert!(
            format!("{err_untrusted:#}").contains("untrusted builds may neither read nor write"),
            "unexpected untrusted snapshot error: {err_untrusted:#}"
        );
    }

    // Capture legitimately as trusted.
    run_mcp_frameworks(&json!({
        "action": "snapshot_capture",
        "store": store_dir,
        "kind": "pods",
        "lockfile": lockfile,
        "source": src_pods,
        "env_tag": "ios-xcode26.4",
    }))
    .await
    .unwrap();

    // 04-2: restoring onto simulated ~/Documents outside repo_dir MUST fail without deleting files.
    let docs = td.path().join("Documents");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("secret.txt"), "keep-me").unwrap();
    let err_docs = run_mcp_frameworks(&json!({
        "action": "snapshot_restore",
        "store": store_dir,
        "kind": "pods",
        "repo_dir": repo,
        "lockfile": lockfile,
        "target": docs,
        "env_tag": "ios-xcode26.4",
    }))
    .await
    .unwrap_err();
    assert!(
        format!("{err_docs:#}").contains("unsafe snapshot restore target"),
        "unexpected restore guard error: {err_docs:#}"
    );
    assert_eq!(
        fs::read_to_string(docs.join("secret.txt")).unwrap(),
        "keep-me"
    );

    // Restore legitimately inside repo, then verify CLI verify exits non-zero on lockfile change (04-4).
    let restored_pods = repo.join("ios/Pods");
    run_mcp_frameworks(&json!({
        "action": "snapshot_restore",
        "store": store_dir,
        "kind": "pods",
        "repo_dir": repo,
        "lockfile": lockfile,
        "target": restored_pods,
        "env_tag": "ios-xcode26.4",
    }))
    .await
    .unwrap();

    // CLI verify succeeds while lockfile matches.
    run_frameworks_sub(
        FrameworksSub::Snapshot {
            sub: FrameworkSnapshotSub::Verify {
                dir: restored_pods.clone(),
                lockfile: lockfile.clone(),
                store: Some(store_dir.clone()),
            },
        },
        false,
    )
    .unwrap();

    // Mutate lockfile without touching Pods/ -> CLI verify MUST return Err (non-zero exit)!
    fs::write(&lockfile, "PODS:\n  - React (0.80.0)\n").unwrap();
    let err_verify = run_frameworks_sub(
        FrameworksSub::Snapshot {
            sub: FrameworkSnapshotSub::Verify {
                dir: restored_pods,
                lockfile,
                store: Some(store_dir),
            },
        },
        false,
    )
    .unwrap_err();
    assert!(
        err_verify
            .to_string()
            .contains("snapshot stamp verification failed"),
        "expected non-zero CLI error on lockfile drift, got {err_verify}"
    );
}

fn write_exec_script(path: &Path, body: &str) {
    xcloom_test_support::write_cached_stub_script(path, body);
}

#[tokio::test]
async fn p2_04_5_cli_and_mcp_snapshot_keys_auto_derive_env_tag_and_v2_inputs() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("rn-v2-app");
    make_rn_repo(&repo);
    fs::write(
        repo.join("package.json"),
        r#"{"name":"sample-rn","scripts":{"postinstall":"patch-package"},"dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
    )
    .unwrap();
    fs::create_dir_all(repo.join("patches")).unwrap();
    fs::write(
        repo.join("patches/react-native+0.79.0.patch"),
        "diff --git a/a b/a\n+v1\n",
    )
    .unwrap();

    let store_dir = td.path().join("snap-store");
    let src_nm = td.path().join("src-nm");
    fs::create_dir_all(src_nm.join("react")).unwrap();
    fs::create_dir_all(src_nm.join(".pnpm")).unwrap();
    fs::write(src_nm.join("react/index.js"), "module.exports = 1;\n").unwrap();
    fs::write(src_nm.join(".pnpm/lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

    let src_pods = td.path().join("src-pods");
    fs::create_dir_all(src_pods.join("React")).unwrap();
    fs::write(src_pods.join("React/React.h"), "// react\n").unwrap();
    fs::write(
        src_pods.join("Manifest.lock"),
        "PODS:\n  - React (0.79.0)\n",
    )
    .unwrap();

    // Fixed tool path whose reported version changes from v22.3.0 to v22.11.0.
    let fake_node = td.path().join("tools/bin/node");
    let fake_pod = td.path().join("tools/bin/pod");
    write_exec_script(&fake_node, "#!/bin/sh\necho v22.3.0\n");
    write_exec_script(&fake_pod, "#!/bin/sh\necho 1.16.2\n");

    let js_lock = repo.join("pnpm-lock.yaml");
    let pod_lock = repo.join("ios/Podfile.lock");

    // 1. Auto env_tag via MCP (env_tag omitted): captures node_modules under Node v22.3.0.
    let cap_nm_v22_3: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_capture",
            "store": store_dir,
            "repo_dir": repo,
            "kind": "node_modules",
            "lockfile": js_lock,
            "source": src_nm,
            "node_override": fake_node,
            "pod_override": fake_pod,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    let nm_key_v22_3 = cap_nm_v22_3["key"]["key"].as_str().unwrap().to_string();
    let resolved_tag_v22_3 = cap_nm_v22_3["resolved_env_tag"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(resolved_tag_v22_3.starts_with("env-"));

    // Explicit `env_tag: "auto"` produces the exact same key and hits on restore.
    let rest_nm_auto: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_restore",
            "store": store_dir,
            "repo_dir": repo,
            "kind": "node_modules",
            "lockfile": js_lock,
            "target": repo.join("node_modules"),
            "env_tag": "auto",
            "node_override": fake_node,
            "pod_override": fake_pod,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rest_nm_auto["hit"], true);
    assert_eq!(
        rest_nm_auto["key"]["key"].as_str(),
        Some(nm_key_v22_3.as_str())
    );

    // Same tool path reporting v22.11.0 MUST produce a DIFFERENT snapshot key and miss v22.3.0!
    write_exec_script(&fake_node, "#!/bin/sh\necho v22.11.0\n");
    let rest_nm_v22_11: Value = serde_json::from_str(
        &run_mcp_frameworks(&json!({
            "action": "snapshot_restore",
            "store": store_dir,
            "repo_dir": repo,
            "kind": "node_modules",
            "lockfile": js_lock,
            "target": repo.join("node_modules"),
            "node_override": fake_node,
            "pod_override": fake_pod,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    let nm_key_v22_11 = rest_nm_v22_11["key"]["key"].as_str().unwrap().to_string();
    assert_eq!(rest_nm_v22_11["hit"], false);
    assert_ne!(
        nm_key_v22_3, nm_key_v22_11,
        "same tool path reporting v22.3.0 vs v22.11.0 must produce distinct snapshot keys"
    );
    assert_ne!(
        resolved_tag_v22_3,
        rest_nm_v22_11["resolved_env_tag"].as_str().unwrap()
    );

    // Restore v22.3.0 for remaining delta checks via CLI helper (`execute_snapshot_capture`).
    write_exec_script(&fake_node, "#!/bin/sh\necho v22.3.0\n");
    let overrides = ToolOverrides {
        node: Some(fake_node.clone()),
        pod: Some(fake_pod.clone()),
        ..ToolOverrides::default()
    };

    // 2. Changing a file under `patches/` MUST produce a DIFFERENT snapshot key.
    fs::write(
        repo.join("patches/react-native+0.79.0.patch"),
        "diff --git a/a b/a\n+v2\n",
    )
    .unwrap();
    let cap_nm_patch = execute_snapshot_capture(
        &store_dir,
        false,
        DepKind::NodeModules,
        Some(&repo),
        &js_lock,
        None,
        None,
        None,
        &overrides,
        &src_nm,
    )
    .unwrap();
    let nm_key_patch = cap_nm_patch["key"]["key"].as_str().unwrap().to_string();
    assert_ne!(
        nm_key_v22_3, nm_key_patch,
        "modifying patches/ must produce a distinct snapshot key"
    );

    // 3. Changing `package.json` `scripts` MUST produce a DIFFERENT snapshot key.
    fs::write(
        repo.join("package.json"),
        r#"{"name":"sample-rn","scripts":{"postinstall":"patch-package && node fix.js"},"dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
    )
    .unwrap();
    let cap_nm_scripts = execute_snapshot_capture(
        &store_dir,
        false,
        DepKind::NodeModules,
        Some(&repo),
        &js_lock,
        None,
        None,
        None,
        &overrides,
        &src_nm,
    )
    .unwrap();
    let nm_key_scripts = cap_nm_scripts["key"]["key"].as_str().unwrap().to_string();
    assert_ne!(
        nm_key_patch, nm_key_scripts,
        "modifying package.json scripts must produce a distinct snapshot key"
    );

    // 4. Changing `node_modules` lockfile (`pnpm-lock.yaml`) MUST produce a DIFFERENT RN `Pods`
    // snapshot key even when `ios/Podfile.lock` is untouched!
    let cap_pods_a = execute_snapshot_capture(
        &store_dir,
        false,
        DepKind::Pods,
        Some(&repo),
        &pod_lock,
        Some("ios/Podfile.lock"),
        None,
        None,
        &overrides,
        &src_pods,
    )
    .unwrap();
    let pods_key_a = cap_pods_a["key"]["key"].as_str().unwrap().to_string();

    fs::write(
        &js_lock,
        "lockfileVersion: '9.0'\n# updated react-native-reanimated\n",
    )
    .unwrap();
    let cap_pods_b = execute_snapshot_capture(
        &store_dir,
        false,
        DepKind::Pods,
        Some(&repo),
        &pod_lock,
        Some("ios/Podfile.lock"),
        None,
        None,
        &overrides,
        &src_pods,
    )
    .unwrap();
    let pods_key_b = cap_pods_b["key"]["key"].as_str().unwrap().to_string();
    assert_ne!(
        pods_key_a, pods_key_b,
        "changing JS lockfile must change RN Pods snapshot key via chained node_modules_key"
    );

    // 5. Explicit `--env-tag <custom>` continues to work cleanly for capture and restore.
    let cap_custom = execute_snapshot_capture(
        &store_dir,
        false,
        DepKind::Pods,
        Some(&repo),
        &pod_lock,
        Some("ios/Podfile.lock"),
        Some("custom-ios-tag"),
        None,
        &overrides,
        &src_pods,
    )
    .unwrap();
    assert_eq!(cap_custom["resolved_env_tag"], "custom-ios-tag");
    let rest_custom = execute_snapshot_restore(
        &store_dir,
        false,
        DepKind::Pods,
        &repo,
        &pod_lock,
        Some("ios/Podfile.lock"),
        Some("custom-ios-tag"),
        None,
        &overrides,
        &repo.join("ios/Pods"),
    )
    .unwrap();
    assert_eq!(rest_custom["hit"], true);
    assert_eq!(rest_custom["key"]["key"], cap_custom["key"]["key"]);
}

#[test]
fn snapshot_verify_invalid_reports_ok_false_and_valid_false_with_cli_error() {
    let td = TempDir::new().unwrap();
    let store_dir = td.path().join("snap-store");
    let dep_dir = td.path().join("Pods");
    fs::create_dir_all(&dep_dir).unwrap();
    let lockfile = td.path().join("Podfile.lock");
    fs::write(&lockfile, "PODS:\n  - React (0.79.0)\n").unwrap();

    let report = execute_snapshot_verify(&store_dir, false, &dep_dir, &lockfile).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    assert!(report["stamp"].is_null());

    let err = run_frameworks_sub(
        FrameworksSub::Snapshot {
            sub: FrameworkSnapshotSub::Verify {
                dir: dep_dir,
                lockfile,
                store: Some(store_dir),
            },
        },
        true,
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "snapshot_verify_failed");
    assert!(crate::output::Output::was_json_emitted());
}

#[test]
fn prepare_dry_run_honors_cli_tool_overrides() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("rn-repo");
    fs::create_dir_all(repo.join("ios")).unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"rn-repo","dependencies":{"react-native":"0.79.0"}}"#,
    )
    .unwrap();
    fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
    fs::write(repo.join("ios/Podfile"), "platform :ios, '17.0'\n").unwrap();

    let custom_bin_dir = td.path().join("custom-tools");
    fs::create_dir_all(&custom_bin_dir).unwrap();
    let fake_node_22 = custom_bin_dir.join("node-22");
    let fake_node_20 = custom_bin_dir.join("node-20");
    let fake_pod = custom_bin_dir.join("pod");
    xcloom_test_support::write_cached_stub_script(&fake_node_22, "#!/bin/sh\necho v22.0.0\n");
    xcloom_test_support::write_cached_stub_script(&fake_node_20, "#!/bin/sh\necho v20.0.0\n");
    xcloom_test_support::write_cached_stub_script(&fake_pod, "#!/bin/sh\necho 1.16.2\n");

    let overrides_22 = ToolOverrides {
        node: Some(fake_node_22),
        pod: Some(fake_pod.clone()),
        ..Default::default()
    };
    let overrides_20 = ToolOverrides {
        node: Some(fake_node_20),
        pod: Some(fake_pod),
        ..Default::default()
    };
    let report_22 = execute_prepare_report(
        &repo,
        true,
        None,
        &overrides_22,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap();
    let report_20 = execute_prepare_report(
        &repo,
        true,
        None,
        &overrides_20,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap();
    assert_eq!(report_22["dry_run"], json!(true));
    let tag_22 = report_22["plan"]["snapshot_env_tag"]
        .as_str()
        .expect("prepare --dry-run must populate snapshot_env_tag via plan_prepare_with_env");
    let tag_20 = report_20["plan"]["snapshot_env_tag"]
        .as_str()
        .expect("prepare --dry-run must populate snapshot_env_tag via plan_prepare_with_env");
    assert_ne!(
        tag_22, tag_20,
        "changing CLI --node tool override must change prepare --dry-run snapshot_env_tag"
    );
}

#[test]
fn prepare_pod_install_refreshes_fresh_generator_stamp_but_never_masks_stale_project() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct App {}\n").unwrap();
    fs::write(repo.join("project.yml"), "name: App\ntarget_ios: 17\n").unwrap();
    fs::write(repo.join("Podfile"), "platform :ios, '17.0'\n").unwrap();
    fs::write(repo.join("Podfile.lock"), "PODS:\n  - Foo (1.0)\n").unwrap();

    // Stub generator that materializes App.xcodeproj/project.pbxproj from project.yml.
    let fake_gen = td.path().join("tools/gen.sh");
    xcloom_test_support::write_cached_stub_script(
        &fake_gen,
        "#!/bin/sh\nmkdir -p App.xcodeproj\ncp project.yml App.xcodeproj/project.pbxproj\n",
    );
    let gen_cmd = format!("'{}'", fake_gen.display());
    fs::write(
        repo.join(".xcloom.json"),
        serde_json::to_string_pretty(&json!({
            "project": "App.xcodeproj",
            "scheme": "App",
            "project_generator": gen_cmd,
        }))
        .unwrap(),
    )
    .unwrap();

    // Stub pod that creates Pods/Manifest.lock and mutates App.xcodeproj/project.pbxproj.
    let fake_pod = td.path().join("tools/pod");
    xcloom_test_support::write_cached_stub_script(
        &fake_pod,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 1.16.2; exit 0; fi\nmkdir -p Pods\ncp Podfile.lock Pods/Manifest.lock\necho '// pods-integrated' >> App.xcodeproj/project.pbxproj\n",
    );
    let overrides = ToolOverrides {
        pod: Some(fake_pod),
        ..Default::default()
    };
    let cfg = xcloom_core::config::XCLoomRepoConfig::load_optional_with_policy(&repo, false)
        .unwrap()
        .unwrap();

    // 1. Run generator initially so `.xcloom-gen-stamp` is fresh.
    let gen_init = xcloom_worker::local_pipeline::prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "build",
        None,
        false,
        false,
        true,
    )
    .unwrap();
    assert!(gen_init.ran);

    // 2. Run `xcloom prepare` while stamp is fresh -> `pod install` edits pbxproj and stamp is refreshed.
    let rep_fresh = execute_prepare_report(
        &repo,
        false,
        None,
        &overrides,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap();
    assert_eq!(rep_fresh["ok"], json!(true));
    assert!(
        fs::read_to_string(repo.join("App.xcodeproj/project.pbxproj"))
            .unwrap()
            .contains("// pods-integrated")
    );
    let after_fresh = xcloom_worker::local_pipeline::prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "build",
        None,
        false,
        false,
        true,
    )
    .unwrap();
    assert!(
        !after_fresh.ran && after_fresh.skipped_fresh,
        "fresh generator stamp refreshed after pod install must skip regeneration"
    );

    // 3. Simulate `git pull` modifying project.yml + Podfile.lock (stamp is now STALE before prepare).
    fs::write(repo.join("project.yml"), "name: App\ntarget_ios: 18\n").unwrap();
    fs::write(repo.join("Podfile.lock"), "PODS:\n  - Foo (2.0)\n").unwrap();
    let rep_stale = execute_prepare_report(
        &repo,
        false,
        None,
        &overrides,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap();
    assert_eq!(rep_stale["ok"], json!(true));
    // Stamp MUST still be stale so the next build regenerates the project from the updated project.yml!
    let after_stale = xcloom_worker::local_pipeline::prepare_local_project_generator(
        &repo,
        Some(&cfg),
        "build",
        None,
        false,
        false,
        true,
    )
    .unwrap();
    assert!(
        after_stale.ran,
        "prepare must never refresh a generator stamp that was already stale before pod install"
    );
    assert!(
        fs::read_to_string(repo.join("App.xcodeproj/project.pbxproj"))
            .unwrap()
            .contains("target_ios: 18"),
        "regenerated project.pbxproj must reflect the updated project.yml"
    );
}
