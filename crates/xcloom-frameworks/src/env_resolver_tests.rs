use super::*;
use crate::detect::detect_project;
use tempfile::TempDir;

fn make_executable(path: &Path) {
    xcloom_test_support::write_cached_stub_script(path, "#!/bin/sh\nexit 0\n");
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

#[test]
fn strips_host_secrets_and_picks_highest_nvm_semver() {
    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo.path(), "package-lock.json", "{}");
    write_file(repo.path(), "ios/Podfile", "platform :ios, '16.0'\n");
    let det = detect_project(repo.path()).unwrap();

    let home = TempDir::new().unwrap();
    make_executable(&home.path().join(".nvm/versions/node/v20.18.0/bin/node"));
    make_executable(&home.path().join(".nvm/versions/node/v22.2.0/bin/node"));
    make_executable(&home.path().join(".nvm/versions/node/v22.10.0/bin/node"));
    make_executable(&home.path().join(".nvm/versions/node/v22.10.0/bin/npm"));
    make_executable(&home.path().join(".rbenv/shims/pod"));

    let mut host_env = BTreeMap::new();
    host_env.insert(
        "AWS_SECRET_ACCESS_KEY".to_string(),
        "aws-secret".to_string(),
    );
    host_env.insert("AWS_ACCESS_KEY_ID".to_string(), "AKIA1234".to_string());
    host_env.insert("GITHUB_TOKEN".to_string(), "ghp_secret".to_string());
    host_env.insert("OPENAI_API_KEY".to_string(), "sk-secret".to_string());
    host_env.insert("XCLOOM_TEST_SECRET".to_string(), "leaked".to_string());

    let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env);
    let res = resolve_build_env(&det, &cfg);

    assert!(
        res.missing_tools.is_empty(),
        "unexpected missing: {:?}",
        res.missing_tools
    );
    let expected_node =
        fs::canonicalize(home.path().join(".nvm/versions/node/v22.10.0/bin/node")).unwrap();
    let expected_pod = fs::canonicalize(home.path().join(".rbenv/shims/pod")).unwrap();
    assert_eq!(
        res.vars.get("NODE_BINARY").map(String::as_str),
        Some(expected_node.to_string_lossy().as_ref())
    );
    assert_eq!(
        res.vars.get("POD_BINARY").map(String::as_str),
        Some(expected_pod.to_string_lossy().as_ref())
    );
    assert_eq!(
        res.vars.get("LANG").map(String::as_str),
        Some("en_US.UTF-8")
    );
    assert_eq!(
        res.vars.get("LC_ALL").map(String::as_str),
        Some("en_US.UTF-8")
    );

    // Strict secret isolation: none of the injected host secrets may appear.
    for secret_key in [
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "XCLOOM_TEST_SECRET",
    ] {
        assert!(
            !res.vars.contains_key(secret_key),
            "secret {secret_key} leaked into resolved env!"
        );
    }

    // Resolved node bin dir must be prepended to PATH.
    let path_val = res.vars.get("PATH").unwrap();
    let node_bin_dir = expected_node.parent().unwrap();
    assert!(path_val.starts_with(node_bin_dir.to_string_lossy().as_ref()));
}

#[test]
fn reports_explicit_missing_tool_with_exact_searched_paths() {
    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"expo":"~52.0.0"}}"#,
    );
    let det = detect_project(repo.path()).unwrap();

    let home = TempDir::new().unwrap();
    let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new());
    let res = resolve_build_env(&det, &cfg);

    assert!(!res.is_complete());
    assert!(!res.vars.contains_key("NODE_BINARY"));
    assert_eq!(res.missing_tools.len(), 1);
    let missing = &res.missing_tools[0];
    assert_eq!(missing.tool_name, "node");
    assert_eq!(missing.required_by, FrameworkKind::Expo);
    assert!(
        !missing.searched_paths.is_empty(),
        "searched_paths must record attempted locations"
    );
    assert!(missing
        .searched_paths
        .iter()
        .any(|p| p.ends_with(".volta/bin/node")));
}

#[test]
fn resolves_flutter_root_and_pub_cache() {
    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "pubspec.yaml",
        "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n",
    );
    let det = detect_project(repo.path()).unwrap();

    let home = TempDir::new().unwrap();
    let sdk = home.path().join("development/flutter");
    make_executable(&sdk.join("bin/flutter"));
    fs::create_dir_all(home.path().join(".pub-cache")).unwrap();

    let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new());
    let res = resolve_build_env(&det, &cfg);

    assert!(res.is_complete());
    assert_eq!(
        PathBuf::from(res.vars.get("FLUTTER_ROOT").unwrap()),
        fs::canonicalize(&sdk).unwrap()
    );
    assert_eq!(
        PathBuf::from(res.vars.get("PUB_CACHE").unwrap()),
        fs::canonicalize(home.path().join(".pub-cache")).unwrap()
    );
}

#[test]
fn resolves_kmp_java_home_and_skips_non_executable_files() {
    let repo = TempDir::new().unwrap();
    write_file(repo.path(), "gradlew", "#!/bin/sh\n");
    write_file(
        repo.path(),
        "shared/build.gradle.kts",
        "plugins { kotlin(\"multiplatform\") }\n",
    );
    let det = detect_project(repo.path()).unwrap();

    let home = TempDir::new().unwrap();
    let jdk_dir = home.path().join(".local/opt/jdk-21.0.1/Contents/Home");
    make_executable(&jdk_dir.join("bin/java"));

    let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new());
    let res = resolve_build_env(&det, &cfg);

    assert!(res.is_complete());
    assert_eq!(
        PathBuf::from(res.vars.get("JAVA_HOME").unwrap()),
        fs::canonicalize(&jdk_dir).unwrap()
    );
}

#[test]
fn semver_ordering_prefers_higher_numeric_version_over_lexical() {
    assert!(parse_semver_key("v22.10.0") > parse_semver_key("v22.2.0"));
    assert!(parse_semver_key("v20.18.0") > parse_semver_key("v9.9.9"));
    assert!(parse_semver_key("jdk-21.0.12") > parse_semver_key("jdk-17.0.9"));
}

#[cfg(unix)]
#[test]
fn p1_04_7_canonicalizes_tools_and_filters_ephemeral_fnm_multishells() {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo.path(), "package-lock.json", "{}");
    let det = detect_project(repo.path()).unwrap();

    let home = TempDir::new().unwrap();
    // Real fnm installation with npm symlink pointing to `npm-cli.js`.
    let fnm_install = home
        .path()
        .join(".local/share/fnm/node-versions/v22.10.0/installation");
    let real_node = fnm_install.join("bin/node");
    make_executable(&real_node);
    let npm_cli = fnm_install.join("lib/node_modules/npm/bin/npm-cli.js");
    make_executable(&npm_cli);
    symlink(
        "../lib/node_modules/npm/bin/npm-cli.js",
        fnm_install.join("bin/npm"),
    )
    .unwrap();

    // Ephemeral fnm_multishells/<pid>_<ts> symlink pointing to `fnm_install`.
    let multishell = home.path().join("fnm_multishells/99999_1700000001");
    fs::create_dir_all(multishell.parent().unwrap()).unwrap();
    symlink(&fnm_install, &multishell).unwrap();

    let mut host_env = BTreeMap::new();
    host_env.insert(
        "PATH".to_string(),
        multishell.join("bin").to_string_lossy().into_owned(),
    );
    let res = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env),
    );
    assert!(res.is_complete(), "expected complete env: {res:?}");
    let node_val = res.vars.get("NODE_BINARY").unwrap();
    assert!(
        !node_val.contains("fnm_multishells"),
        "NODE_BINARY must not retain ephemeral fnm_multishells path: {node_val}"
    );
    assert_eq!(
        PathBuf::from(node_val),
        fs::canonicalize(&real_node).unwrap()
    );
    let path_val = res.vars.get("PATH").unwrap();
    assert!(
        !path_val.contains("fnm_multishells"),
        "PATH must not retain ephemeral fnm_multishells dir: {path_val}"
    );
    // npm symlink canonicalized to npm-cli.js, while stable bin dir containing `npm` stays in PATH.
    assert_eq!(
        PathBuf::from(res.vars.get("NPM_BINARY").unwrap()),
        fs::canonicalize(&npm_cli).unwrap()
    );
    assert!(res
        .path_entries
        .contains(&fs::canonicalize(fnm_install.join("bin")).unwrap()));

    // Case B: Non-symlink binary inside fnm_multishells must be skipped in favor of stable nvm node.
    let home2 = TempDir::new().unwrap();
    let eph_dir = home2.path().join("fnm_multishells/88888_1700000002/bin");
    make_executable(&eph_dir.join("node"));
    make_executable(&eph_dir.join("npm"));
    let stable_nvm = home2.path().join(".nvm/versions/node/v22.10.0/bin");
    make_executable(&stable_nvm.join("node"));
    make_executable(&stable_nvm.join("npm"));

    let mut host_env2 = BTreeMap::new();
    host_env2.insert("PATH".to_string(), eph_dir.to_string_lossy().into_owned());
    let res2 = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home2.path().to_path_buf(), host_env2),
    );
    assert!(
        res2.is_complete(),
        "expected fallback to stable nvm: {res2:?}"
    );
    assert_eq!(
        PathBuf::from(res2.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(stable_nvm.join("node")).unwrap()
    );
}

#[test]
fn p1_04_7_honors_repo_node_version_pins_and_reports_mismatch_explicitly() {
    let home = TempDir::new().unwrap();
    let nvm20 = home.path().join(".nvm/versions/node/v20.18.0/bin");
    let nvm22 = home.path().join(".nvm/versions/node/v22.10.0/bin");
    make_executable(&nvm20.join("node"));
    make_executable(&nvm20.join("npm"));
    make_executable(&nvm22.join("node"));
    make_executable(&nvm22.join("npm"));

    // 1. `.nvmrc` pinning `20` must select v20.18.0 instead of highest nvm v22.10.0.
    let repo_nvmrc = TempDir::new().unwrap();
    write_file(
        repo_nvmrc.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo_nvmrc.path(), "package-lock.json", "{}");
    write_file(repo_nvmrc.path(), ".nvmrc", "20\n");
    let det1 = detect_project(repo_nvmrc.path()).unwrap();
    let res1 = resolve_build_env(
        &det1,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(
        res1.is_complete(),
        "expected complete match for .nvmrc 20: {res1:?}"
    );
    assert_eq!(
        PathBuf::from(res1.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(nvm20.join("node")).unwrap()
    );
    assert_eq!(
        res1.tool_versions.get("node").map(String::as_str),
        Some("20.18.0")
    );

    // 2. `.node-version` pinning exact `v20.18.0`.
    let repo_nv = TempDir::new().unwrap();
    write_file(
        repo_nv.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo_nv.path(), "package-lock.json", "{}");
    write_file(repo_nv.path(), ".node-version", "v20.18.0\n");
    let det2 = detect_project(repo_nv.path()).unwrap();
    let res2 = resolve_build_env(
        &det2,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(res2.is_complete());
    assert_eq!(
        PathBuf::from(res2.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(nvm20.join("node")).unwrap()
    );

    // 3. `package.json` `engines.node` requiring `>=18 <20` when only 20 & 22 are installed:
    //    MUST still populate best candidate NODE_BINARY + PATH + sibling npm (no false `npm missing`),
    //    while recording explicit ToolVersionMismatch and a clear warning.
    let repo_eng = TempDir::new().unwrap();
    write_file(
        repo_eng.path(),
        "package.json",
        r#"{"name":"app","engines":{"node":">=18 <20"},"dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo_eng.path(), "package-lock.json", "{}");
    let det3 = detect_project(repo_eng.path()).unwrap();
    let res3 = resolve_build_env(
        &det3,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(!res3.is_complete());
    assert_eq!(
        PathBuf::from(res3.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(nvm22.join("node")).unwrap(),
        "best available candidate must stay populated in NODE_BINARY on version pin mismatch"
    );
    assert!(
        res3.missing_tools.is_empty(),
        "sibling npm next to fallback candidate node must not be falsely flagged missing: {:?}",
        res3.missing_tools
    );
    assert_eq!(res3.version_mismatches.len(), 1);
    assert_eq!(res3.version_mismatches[0].tool_name, "node");
    assert_eq!(
        res3.version_mismatches[0].pin_source,
        "package.json#engines.node"
    );
    assert_eq!(res3.version_mismatches[0].required, ">=18 <20");
    assert!(
        res3.warnings
            .iter()
            .any(|w| w.contains("package.json#engines.node") && w.contains(">=18 <20")),
        "expected mismatch warning, got {:?}",
        res3.warnings
    );
}

#[test]
fn p1_04_7_fix_a_nvmrc_mismatch_retains_node_binary_path_and_sibling_npm_with_warning() {
    let home = TempDir::new().unwrap();
    let nvm22_11 = home.path().join(".nvm/versions/node/v22.11.0/bin");
    make_executable(&nvm22_11.join("node"));
    make_executable(&nvm22_11.join("npm"));

    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"rn-app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo.path(), "package-lock.json", "{}");
    write_file(repo.path(), ".nvmrc", "20\n");

    let det = detect_project(repo.path()).unwrap();
    let res = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
    );

    let expected_node = fs::canonicalize(nvm22_11.join("node")).unwrap();
    let expected_dir = expected_node.parent().unwrap().to_path_buf();
    assert_eq!(
        res.vars.get("NODE_BINARY").map(PathBuf::from),
        Some(expected_node),
        "NODE_BINARY must remain populated with v22.11.0 on .nvmrc mismatch"
    );
    assert!(
        res.path_entries.contains(&expected_dir),
        "PATH entries must include v22.11.0 bin dir: {:?}",
        res.path_entries
    );
    assert!(
        res.vars
            .get("PATH")
            .unwrap()
            .contains(expected_dir.to_string_lossy().as_ref()),
        "PATH must include v22.11.0 bin dir"
    );
    assert!(
        res.missing_tools.is_empty(),
        "sibling npm must be resolved (never falsely reported missing): {:?}",
        res.missing_tools
    );
    assert_eq!(
        res.vars.get("NPM_BINARY").map(PathBuf::from),
        Some(fs::canonicalize(nvm22_11.join("npm")).unwrap())
    );
    assert_eq!(res.version_mismatches.len(), 1);
    assert_eq!(res.version_mismatches[0].pin_source, ".nvmrc");
    assert_eq!(res.version_mismatches[0].required, "20");
    assert_eq!(res.version_mismatches[0].actual, "22.11.0");
    assert!(!res.is_complete());
    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains(".nvmrc") && w.contains("20") && w.contains("22.11.0")),
        "warnings must mention the .nvmrc mismatch: {:?}",
        res.warnings
    );
}

#[test]
fn p1_04_7_resolves_cross_location_js_pm_and_reports_missing_pm_in_missing_tools() {
    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    let det = detect_project(repo.path()).unwrap();

    let home = TempDir::new().unwrap();
    let nvm_bin = home.path().join(".nvm/versions/node/v22.10.0/bin");
    make_executable(&nvm_bin.join("node"));

    // 1. Node exists in nvm, pnpm is NOT installed anywhere -> pnpm MUST be in missing_tools.
    let res_missing = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(!res_missing.is_complete());
    assert!(res_missing.vars.contains_key("NODE_BINARY"));
    assert!(
        res_missing
            .missing_tools
            .iter()
            .any(|m| m.tool_name == "pnpm"),
        "expected pnpm in missing_tools, got {:?}",
        res_missing.missing_tools
    );

    // 2. Node in nvm + pnpm in separate Homebrew-like bin dir on host PATH -> BOTH resolved!
    let brew_bin = home.path().join("homebrew/bin");
    make_executable(&brew_bin.join("pnpm"));
    let mut host_env = BTreeMap::new();
    host_env.insert("PATH".to_string(), brew_bin.to_string_lossy().into_owned());
    let res_split = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env),
    );
    assert!(
        res_split.is_complete(),
        "nvm node + brew pnpm must resolve cleanly: {:?}",
        res_split.missing_tools
    );
    assert_eq!(
        PathBuf::from(res_split.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(nvm_bin.join("node")).unwrap()
    );
    assert_eq!(
        PathBuf::from(res_split.vars.get("PNPM_BINARY").unwrap()),
        fs::canonicalize(brew_bin.join("pnpm")).unwrap()
    );
    assert!(res_split
        .path_entries
        .contains(&fs::canonicalize(&nvm_bin).unwrap()));
    assert!(res_split
        .path_entries
        .contains(&fs::canonicalize(&brew_bin).unwrap()));
}

#[cfg(unix)]
#[test]
fn p1_04_5_derive_env_tag_is_cross_shell_deterministic_and_sensitive_to_version_and_arch() {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo.path(), "package-lock.json", "{}");
    let det = detect_project(repo.path()).unwrap();

    let shared_root = TempDir::new().unwrap();
    let node_22_3 = shared_root
        .path()
        .join("fnm/node-versions/v22.3.0/installation");
    make_executable(&node_22_3.join("bin/node"));
    make_executable(&node_22_3.join("bin/npm"));

    let node_22_11 = shared_root
        .path()
        .join("fnm/node-versions/v22.11.0/installation");
    make_executable(&node_22_11.join("bin/node"));
    make_executable(&node_22_11.join("bin/npm"));

    // Two shells with different HOME, TMPDIR, and ephemeral fnm_multishells paths
    // pointing to the SAME underlying v22.3.0 installation.
    let shell_a_home = TempDir::new().unwrap();
    let shell_a_eph = shell_a_home.path().join("fnm_multishells/1111_1700000001");
    fs::create_dir_all(shell_a_eph.parent().unwrap()).unwrap();
    symlink(&node_22_3, &shell_a_eph).unwrap();
    let env_a = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(
            shell_a_home.path().to_path_buf(),
            BTreeMap::from([
                (
                    "PATH".to_string(),
                    shell_a_eph.join("bin").to_string_lossy().into_owned(),
                ),
                ("TMPDIR".to_string(), "/tmp/shell-a".to_string()),
            ]),
        ),
    );

    let shell_b_home = TempDir::new().unwrap();
    let shell_b_eph = shell_b_home.path().join("fnm_multishells/2222_1700009999");
    fs::create_dir_all(shell_b_eph.parent().unwrap()).unwrap();
    symlink(&node_22_3, &shell_b_eph).unwrap();
    let env_b = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(
            shell_b_home.path().to_path_buf(),
            BTreeMap::from([
                (
                    "PATH".to_string(),
                    shell_b_eph.join("bin").to_string_lossy().into_owned(),
                ),
                ("TMPDIR".to_string(), "/tmp/shell-b".to_string()),
            ]),
        ),
    );

    let tag_a = derive_env_tag_from_resolved_env(&env_a);
    let tag_b = derive_env_tag_from_resolved_env(&env_b);
    assert_eq!(
        tag_a, tag_b,
        "identical underlying toolchains across shells must yield identical env_tag"
    );
    assert!(tag_a.contains(std::env::consts::ARCH));

    let digest_suffix = |tag: &str| -> String { tag.rsplit('-').next().unwrap().to_string() };

    // Different Node version (v22.11.0 vs v22.3.0) MUST yield a different env_tag.
    let env_22_11 = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(
            shell_a_home.path().to_path_buf(),
            BTreeMap::from([(
                "PATH".to_string(),
                node_22_11.join("bin").to_string_lossy().into_owned(),
            )]),
        ),
    );
    let tag_22_11 = derive_env_tag_from_resolved_env(&env_22_11);
    assert_ne!(
        tag_a, tag_22_11,
        "different Node versions must produce distinct env_tag"
    );

    // Same exact binary path, different version (via `include/node/node_version.h`) MUST change
    // the hashed digest suffix (fails if version hashing is removed!).
    let same_path_prefix = shared_root.path().join("fixed-node");
    make_executable(&same_path_prefix.join("bin/node"));
    make_executable(&same_path_prefix.join("bin/npm"));
    write_file(
        &same_path_prefix,
        "include/node/node_version.h",
        "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 3\n#define NODE_PATCH_VERSION 0\n",
    );
    let env_same_v1 = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(
            shell_a_home.path().to_path_buf(),
            BTreeMap::from([(
                "PATH".to_string(),
                same_path_prefix.join("bin").to_string_lossy().into_owned(),
            )]),
        ),
    );
    write_file(
        &same_path_prefix,
        "include/node/node_version.h",
        "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 11\n#define NODE_PATCH_VERSION 0\n",
    );
    let env_same_v2 = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(
            shell_a_home.path().to_path_buf(),
            BTreeMap::from([(
                "PATH".to_string(),
                same_path_prefix.join("bin").to_string_lossy().into_owned(),
            )]),
        ),
    );
    assert_eq!(
        env_same_v1.vars.get("NODE_BINARY"),
        env_same_v2.vars.get("NODE_BINARY")
    );
    assert_eq!(
        env_same_v1.tool_versions.get("node").map(String::as_str),
        Some("22.3.0")
    );
    assert_eq!(
        env_same_v2.tool_versions.get("node").map(String::as_str),
        Some("22.11.0")
    );
    let tag_same_v1 = derive_env_tag_from_resolved_env(&env_same_v1);
    let tag_same_v2 = derive_env_tag_from_resolved_env(&env_same_v2);
    assert_ne!(
        digest_suffix(&tag_same_v1),
        digest_suffix(&tag_same_v2),
        "same tool path with different version must change hashed digest suffix"
    );

    // Different CPU arch (arm64 vs x86_64 Rosetta) MUST change BOTH the tag AND the hashed
    // digest suffix (fails if arch hashing into SHA-256 is removed!).
    let tag_arm = derive_env_tag_from_resolved_env_for_arch(&env_a, "aarch64");
    let tag_x64 = derive_env_tag_from_resolved_env_for_arch(&env_a, "x86_64");
    assert_ne!(
        tag_arm, tag_x64,
        "different CPU architectures must produce distinct env_tag"
    );
    assert_ne!(
        digest_suffix(&tag_arm),
        digest_suffix(&tag_x64),
        "different CPU architectures must change hashed digest suffix, not just prefix"
    );
}

#[cfg(unix)]
#[test]
fn resolves_local_bin_and_asdf_and_mise_shims_node_under_empty_path() {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"rn-local-node","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(repo.path(), "package-lock.json", "{}");
    let det = detect_project(repo.path()).unwrap();

    // 1. `~/.local/bin/node` symlinked into a per-user runtime manager install (exact Bug #4 scenario).
    let home_local = TempDir::new().unwrap();
    let runtime_bin = home_local
        .path()
        .join(".local/share/runtime-manager/runtimes/node-v26.10.0-darwin-arm64/bin");
    make_executable(&runtime_bin.join("node"));
    make_executable(&runtime_bin.join("npm"));
    fs::create_dir_all(home_local.path().join(".local/bin")).unwrap();
    symlink(
        runtime_bin.join("node"),
        home_local.path().join(".local/bin/node"),
    )
    .unwrap();

    let res_local = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home_local.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(
        res_local.is_complete(),
        "expected ~/.local/bin/node to resolve under empty PATH: {res_local:?}"
    );
    assert_eq!(
        PathBuf::from(res_local.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(runtime_bin.join("node")).unwrap()
    );
    assert_eq!(
        PathBuf::from(res_local.vars.get("NPM_BINARY").unwrap()),
        fs::canonicalize(runtime_bin.join("npm")).unwrap()
    );
    assert_eq!(
        res_local.tool_versions.get("node").map(String::as_str),
        Some("26.10.0")
    );

    // 2. `~/.asdf/shims/node` under empty PATH.
    let home_asdf = TempDir::new().unwrap();
    let asdf_shims = home_asdf.path().join(".asdf/shims");
    make_executable(&asdf_shims.join("node"));
    make_executable(&asdf_shims.join("npm"));

    let res_asdf = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home_asdf.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(
        res_asdf.is_complete(),
        "expected ~/.asdf/shims/node to resolve under empty PATH: {res_asdf:?}"
    );
    assert_eq!(
        PathBuf::from(res_asdf.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(asdf_shims.join("node")).unwrap()
    );

    // 3. `~/.local/share/mise/shims/node` under empty PATH.
    let home_mise = TempDir::new().unwrap();
    let mise_shims = home_mise.path().join(".local/share/mise/shims");
    make_executable(&mise_shims.join("node"));
    make_executable(&mise_shims.join("npm"));

    let res_mise = resolve_build_env(
        &det,
        &EnvResolverConfig::hermetic(home_mise.path().to_path_buf(), BTreeMap::new()),
    );
    assert!(
        res_mise.is_complete(),
        "expected ~/.local/share/mise/shims/node to resolve under empty PATH: {res_mise:?}"
    );
    assert_eq!(
        PathBuf::from(res_mise.vars.get("NODE_BINARY").unwrap()),
        fs::canonicalize(mise_shims.join("node")).unwrap()
    );
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]

    #[test]
    fn arbitrary_secret_env_keys_never_leak_into_resolved_env(
        suffix in "[A-Z0-9_]{1,16}",
        val in "[a-zA-Z0-9_-]{4,24}",
    ) {
        static FIXTURE: std::sync::OnceLock<(TempDir, ProjectDetection, TempDir)> =
            std::sync::OnceLock::new();
        let (_repo, det, home) = FIXTURE.get_or_init(|| {
            let repo = TempDir::new().unwrap();
            write_file(
                repo.path(),
                "package.json",
                r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
            );
            let det = detect_project(repo.path()).unwrap();
            let home = TempDir::new().unwrap();
            make_executable(&home.path().join(".volta/bin/node"));
            (repo, det, home)
        });

        let secret_keys = [
            format!("AWS_{suffix}"),
            format!("GITHUB_{suffix}"),
            format!("OPENAI_{suffix}"),
            format!("CUSTOM_SECRET_{suffix}"),
        ];
        let mut host_env = BTreeMap::new();
        for k in &secret_keys {
            host_env.insert(k.clone(), val.clone());
        }
        let res = resolve_build_env(
            det,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env),
        );
        for k in &secret_keys {
            proptest::prop_assert!(!res.vars.contains_key(k));
        }
    }
}
