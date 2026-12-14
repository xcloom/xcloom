use plist::{Dictionary, Value as PlistValue};
use proptest::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use xcloom_core::batch_codec::{decode_blob_batch, encode_blob_batch};
use xcloom_core::config::{WorkerRole, XCLoomRepoConfig};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};
use xcloom_worker::{
    compute_project_generator_stamp, contains_compiler_plugin_or_macro_flag,
    load_repo_or_fallback_config, resolve_xcode_extra_settings_for_job,
    run_or_skip_project_generator, run_or_skip_project_generator_with, sync_source_from_manifest,
    sync_tree_from_blob_cache_specs, validate_repo_config_zero_trust, validate_repo_xcode_setting,
    ManifestFileSpec, GEN_STAMP_FILENAME, TREE_STATE_FILENAME,
};

fn prop_config_48() -> ProptestConfig {
    ProptestConfig {
        cases: 12,
        max_shrink_iters: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[cfg(unix)]
fn file_mtime_and_mode(path: &Path) -> ((i64, i64), u32) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(path).expect("stat file");
    (
        (meta.mtime(), meta.mtime_nsec()),
        meta.permissions().mode() & 0o777,
    )
}

#[cfg(not(unix))]
fn file_mtime_and_mode(path: &Path) -> ((i64, i64), u32) {
    let meta = fs::symlink_metadata(path).expect("stat file");
    let pair = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs() as i64, i64::from(d.subsec_nanos())))
        .unwrap_or((0, 0));
    (pair, 0o644)
}

#[cfg(unix)]
fn set_synthetic_mtime(path: &Path, sec: i64, nsec: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0, "utimensat failed on {}", path.display());
}

fn shared_prop_blob_cache() -> &'static Path {
    static BLOB_CACHE_DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    BLOB_CACHE_DIR
        .get_or_init(|| tempfile::tempdir().expect("shared prop blob cache tempdir"))
        .path()
}

fn store_blob_and_spec(
    blob_cache: &Path,
    rel_path: &str,
    bytes: &[u8],
    mode: u32,
) -> ManifestFileSpec {
    let digest = hex::encode(Sha256::digest(bytes));
    let bp = blob_cache.join(&digest[..2]).join(&digest);
    if !bp.is_file() {
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fs::create_dir_all(bp.parent().unwrap()).unwrap();
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = bp.with_extension(format!("tmp-{}-{seq}", std::process::id()));
        if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, &bp).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
    ManifestFileSpec {
        path: rel_path.to_string(),
        sha256: digest,
        size: bytes.len() as u64,
        mode: mode & 0o777,
    }
}

/// Deterministic in-process XcodeGen simulator that reads `project.yml` + walks `src_dir`
/// (excluding `.git`, `build`, `*.xcodeproj`, `*.xcworkspace`, and `.xcloom-*` cache files)
/// to materialize `App.xcodeproj/project.pbxproj`.
fn synthesize_pbxproj(src_dir: &Path) -> anyhow::Result<()> {
    let project_yml = fs::read_to_string(src_dir.join("project.yml")).unwrap_or_default();
    let mut tracked: BTreeMap<String, u32> = BTreeMap::new();
    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for ent in fs::read_dir(&cur)? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if name == ".git"
                || name == "build"
                || name == "DerivedData"
                || name == ".build"
                || name.ends_with(".xcodeproj")
                || name.ends_with(".xcworkspace")
                || name == GEN_STAMP_FILENAME
                || name == TREE_STATE_FILENAME
                || name == ".x8.yml"
            {
                continue;
            }
            let p = ent.path();
            let smeta = fs::symlink_metadata(&p)?;
            if smeta.is_dir() {
                stack.push(p);
            } else if smeta.is_file() {
                let rel = p
                    .strip_prefix(src_dir)?
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let (_, mode) = file_mtime_and_mode(&p);
                tracked.insert(rel, mode & 0o111);
            }
        }
    }

    let mut pbx = String::from("// !$*UTF8*$!\n{\n  archiveVersion = 1;\n");
    pbx.push_str(&format!(
        "  projectSpecDigest = \"{}\";\n",
        hex::encode(Sha256::digest(project_yml.as_bytes()))
    ));
    pbx.push_str("  files = (\n");
    for (rel, exec) in &tracked {
        pbx.push_str(&format!("    \"{rel}:exec={exec:o}\",\n"));
    }
    pbx.push_str("  );\n}\n");

    let proj_dir = src_dir.join("App.xcodeproj");
    fs::create_dir_all(&proj_dir)?;
    fs::write(proj_dir.join("project.pbxproj"), pbx.as_bytes())?;
    Ok(())
}

/// Snapshot all user/project files `(rel_path -> (bytes, mode & 0o777))` inside `dir`,
/// ignoring worker-internal metadata files (`.xcloom-gen-stamp`, `.xcloom-tree-state.json`,
/// `.git`, `build`, `.x8.yml`) while INCLUDING `App.xcodeproj/project.pbxproj`!
fn snapshot_effective_workspace(dir: &Path) -> BTreeMap<String, (Vec<u8>, u32)> {
    let mut snap = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if matches!(
                name.as_str(),
                ".git" | "build" | ".x8.yml" | GEN_STAMP_FILENAME | TREE_STATE_FILENAME
            ) {
                continue;
            }
            let p = ent.path();
            let smeta = fs::symlink_metadata(&p).unwrap();
            if smeta.is_dir() {
                stack.push(p);
            } else if smeta.is_file() {
                let rel = p
                    .strip_prefix(dir)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let (_, mode) = file_mtime_and_mode(&p);
                snap.insert(rel, (fs::read(&p).unwrap(), mode));
            }
        }
    }
    snap
}

fn expected_clean_checkout_in_memory(
    tree: &BTreeMap<String, (Vec<u8>, u32)>,
) -> BTreeMap<String, (Vec<u8>, u32)> {
    let mut out = BTreeMap::new();
    for (rel, (bytes, mode)) in tree {
        #[cfg(unix)]
        let eff = if (mode & 0o777) == 0 {
            0o644
        } else {
            mode & 0o777
        };
        #[cfg(not(unix))]
        let eff = {
            let _ = mode;
            0o644
        };
        out.insert(rel.clone(), (bytes.clone(), eff));
    }
    let project_yml = out
        .get("project.yml")
        .map(|(b, _)| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let mut pbx = String::from("// !$*UTF8*$!\n{\n  archiveVersion = 1;\n");
    pbx.push_str(&format!(
        "  projectSpecDigest = \"{}\";\n",
        hex::encode(Sha256::digest(project_yml.as_bytes()))
    ));
    pbx.push_str("  files = (\n");
    for (rel, (_, eff)) in &out {
        pbx.push_str(&format!("    \"{rel}:exec={:o}\",\n", eff & 0o111));
    }
    pbx.push_str("  );\n}\n");
    out.insert(
        "App.xcodeproj/project.pbxproj".to_string(),
        (pbx.into_bytes(), 0o644),
    );
    out
}

fn materialize_naive_clean_checkout(
    clean_dir: &Path,
    tree: &BTreeMap<String, (Vec<u8>, u32)>,
) -> BTreeMap<String, (Vec<u8>, u32)> {
    let _ = fs::remove_dir_all(clean_dir);
    fs::create_dir_all(clean_dir).unwrap();
    for (rel, (bytes, mode)) in tree {
        let dst = clean_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dst, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let eff = if (mode & 0o777) == 0 {
                0o644
            } else {
                mode & 0o777
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(eff)).unwrap();
        }
    }
    synthesize_pbxproj(clean_dir).unwrap();
    snapshot_effective_workspace(clean_dir)
}

#[derive(Debug, Clone)]
enum PrCommitOp {
    EditExistingSwift { slot: usize, rev: u32 },
    AddNewSwift { slot: usize, rev: u32 },
    DeleteSwift { slot: usize },
    ChmodToggleExec { slot: usize },
    EditProjectYml { target_ios: u8 },
}

fn pr_commit_op_strategy() -> impl Strategy<Value = PrCommitOp> {
    prop_oneof![
        (0usize..6, 1u32..1000).prop_map(|(slot, rev)| PrCommitOp::EditExistingSwift { slot, rev }),
        (0usize..8, 1u32..1000).prop_map(|(slot, rev)| PrCommitOp::AddNewSwift { slot, rev }),
        (1usize..8).prop_map(|slot| PrCommitOp::DeleteSwift { slot }),
        (0usize..4).prop_map(|slot| PrCommitOp::ChmodToggleExec { slot }),
        (16u8..=26u8).prop_map(|target_ios| PrCommitOp::EditProjectYml { target_ios }),
    ]
}

#[test]
fn differential_multi_pr_real_shell_generator_and_prune_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let blob_cache = tmp.path().join("blob-cache");
    let inc_dir = tmp.path().join("inc-src");
    let clean_dir = tmp.path().join("clean-src");
    let counter_file = tmp.path().join("gen_runs.count");
    fs::create_dir_all(&inc_dir).unwrap();

    // Pre-populate preserved directories/files in `inc_dir` to assert `prune_stale_files` NEVER deletes them.
    fs::create_dir_all(inc_dir.join(".git")).unwrap();
    fs::write(inc_dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(inc_dir.join("build")).unwrap();
    fs::write(inc_dir.join("build/keep.o"), b"obj").unwrap();
    fs::write(inc_dir.join(".x8.yml"), b"cache: local\n").unwrap();

    let make_gen_script = |banner: &str| -> Vec<u8> {
        format!(
            "#!/bin/sh\nset -eu\necho x >> '{}'\n[ -d App.xcodeproj ] || mkdir -p App.xcodeproj\n{{\n  printf '// {banner}\\n'\n  while IFS= read -r line; do printf '%s\\n' \"$line\"; done < project.yml\n  for f in Config/* Sources/* Tools/*; do [ -f \"$f\" ] && printf '%s\\n' \"$f\"; done\n}} > App.xcodeproj/project.pbxproj\n",
            counter_file.display()
        )
        .into_bytes()
    };

    let count_runs = || -> usize {
        fs::read_to_string(&counter_file)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    let build_env: HashMap<String, String> = std::env::vars().collect();
    let mut tree: BTreeMap<String, (Vec<u8>, u32)> = BTreeMap::new();
    tree.insert(
        "project.yml".into(),
        (
            b"name: DemoApp\noptions:\n  deploymentTarget: 18.0\n".to_vec(),
            0o644,
        ),
    );
    tree.insert("scripts/gen.sh".into(), (make_gen_script("v1"), 0o755));
    tree.insert(
        "Config/Base.xcconfig".into(),
        (b"SWIFT_VERSION = 6.0\n".to_vec(), 0o644),
    );
    tree.insert(
        "Tools/helper.sh".into(),
        (b"#!/bin/sh\necho helper\n".to_vec(), 0o644),
    );
    tree.insert(
        "Sources/App.swift".into(),
        (b"@main struct DemoApp {}\n".to_vec(), 0o644),
    );
    tree.insert(
        "Sources/HomeView.swift".into(),
        (b"struct HomeView { let title = \"v1\" }\n".to_vec(), 0o644),
    );
    tree.insert(
        "Sources/Model.swift".into(),
        (b"struct ItemModel { let id: Int }\n".to_vec(), 0o644),
    );

    let sync_and_gen =
        |cur_tree: &BTreeMap<String, (Vec<u8>, u32)>| -> (xcloom_worker::SyncTreeReport, bool) {
            let specs: Vec<ManifestFileSpec> = cur_tree
                .iter()
                .map(|(p, (b, m))| store_blob_and_spec(&blob_cache, p, b, *m))
                .collect();
            let rep = sync_tree_from_blob_cache_specs(&specs, &blob_cache, &inc_dir).unwrap();
            let ran = run_or_skip_project_generator(
                &inc_dir,
                "sh scripts/gen.sh",
                "",
                "App.xcodeproj",
                &build_env,
            )
            .unwrap();
            (rep, ran)
        };

    let run_clean_oracle =
        |cur_tree: &BTreeMap<String, (Vec<u8>, u32)>| -> BTreeMap<String, (Vec<u8>, u32)> {
            let _ = fs::remove_dir_all(&clean_dir);
            fs::create_dir_all(&clean_dir).unwrap();
            for (rel, (bytes, mode)) in cur_tree {
                let p = clean_dir.join(rel);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(&p, bytes).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&p, fs::Permissions::from_mode(*mode)).unwrap();
                }
            }
            let saved_runs = fs::read(&counter_file).unwrap_or_default();
            let st = std::process::Command::new("/bin/sh")
                .arg("scripts/gen.sh")
                .current_dir(&clean_dir)
                .envs(&build_env)
                .status()
                .unwrap();
            assert!(st.success());
            fs::write(&counter_file, saved_runs).unwrap();
            snapshot_effective_workspace(&clean_dir)
        };

    let expected_clean_oracle = |cur_tree: &BTreeMap<String, (Vec<u8>, u32)>,
                                 banner: &str|
     -> BTreeMap<String, (Vec<u8>, u32)> {
        let mut out = BTreeMap::new();
        for (rel, (bytes, mode)) in cur_tree {
            let eff = if cfg!(unix) { mode & 0o777 } else { 0o644 };
            out.insert(rel.clone(), (bytes.clone(), eff));
        }
        let mut pbx = Vec::new();
        pbx.extend_from_slice(format!("// {banner}\n").as_bytes());
        if let Some((yml, _)) = cur_tree.get("project.yml") {
            pbx.extend_from_slice(yml);
        }
        let mut paths: Vec<&str> = cur_tree
            .keys()
            .map(String::as_str)
            .filter(|k| {
                k.starts_with("Sources/") || k.starts_with("Tools/") || k.starts_with("Config/")
            })
            .collect();
        paths.sort_unstable();
        for p in paths {
            pbx.extend_from_slice(p.as_bytes());
            pbx.push(b'\n');
        }
        out.insert("App.xcodeproj/project.pbxproj".into(), (pbx, 0o644));
        out
    };

    // PR 1: Initial cold sync + project generation
    let (rep1, ran1) = sync_and_gen(&tree);
    assert!(ran1, "initial checkout must run project_generator");
    assert_eq!(rep1.files_written, 7);
    assert_eq!(count_runs(), 1);
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        run_clean_oracle(&tree)
    );

    #[cfg(unix)]
    {
        set_synthetic_mtime(
            &inc_dir.join("App.xcodeproj/project.pbxproj"),
            1_700_000_111,
            123_000_000,
        );
    }
    let (pbx_mtime_before, _) = file_mtime_and_mode(&inc_dir.join("App.xcodeproj/project.pbxproj"));
    let (model_mtime_before, _) = file_mtime_and_mode(&inc_dir.join("Sources/Model.swift"));

    // PR 2: Edit code INSIDE existing `Sources/HomeView.swift` -> MUST SKIP `project_generator` & keep mtimes!
    tree.insert(
        "Sources/HomeView.swift".into(),
        (
            b"struct HomeView { let title = \"v2-edited-body\"; let count = 42 }\n".to_vec(),
            0o644,
        ),
    );
    let (rep2, ran2) = sync_and_gen(&tree);
    assert!(!ran2, "body-only .swift edit MUST skip project_generator");
    assert_eq!(
        count_runs(),
        1,
        "gen.sh must NOT have executed on .swift body edit"
    );
    assert_eq!(
        rep2.files_written, 1,
        "only the 1 edited .swift file should be written"
    );
    assert_eq!(
        rep2.stat_cache_hits, 6,
        "all 6 unchanged files must hit .xcloom-tree-state.json stat cache"
    );
    assert_eq!(
        file_mtime_and_mode(&inc_dir.join("App.xcodeproj/project.pbxproj")).0,
        pbx_mtime_before,
        "project.pbxproj mtime must stay untouched when project_generator is skipped"
    );
    assert_eq!(
        file_mtime_and_mode(&inc_dir.join("Sources/Model.swift")).0,
        model_mtime_before,
        "unchanged Sources/Model.swift must retain exact (mtime_sec, mtime_nsec)"
    );
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        expected_clean_oracle(&tree, "v1")
    );

    // PR 3: Add a new `.swift` file -> MUST RE-RUN `project_generator`!
    tree.insert(
        "Sources/SettingsView.swift".into(),
        (b"struct SettingsView {}\n".to_vec(), 0o644),
    );
    let (rep3, ran3) = sync_and_gen(&tree);
    assert!(
        ran3,
        "adding a new .swift file MUST re-run project_generator"
    );
    assert_eq!(count_runs(), 2);
    assert_eq!(rep3.files_written, 1);
    assert_eq!(rep3.stat_cache_hits, 7);
    assert_eq!(
        file_mtime_and_mode(&inc_dir.join("Sources/Model.swift")).0,
        model_mtime_before
    );
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        expected_clean_oracle(&tree, "v1")
    );

    // PR 4: Delete `Sources/Model.swift` -> `prune_stale_files` deletes it (preserving .git/build/.x8.yml/.xcodeproj) & RE-RUNS `gen.sh`!
    tree.remove("Sources/Model.swift");
    let (_, ran4) = sync_and_gen(&tree);
    assert!(ran4, "deleting a .swift file MUST re-run project_generator");
    assert_eq!(count_runs(), 3);
    assert!(!inc_dir.join("Sources/Model.swift").exists());
    assert!(inc_dir.join(".git/HEAD").is_file());
    assert!(inc_dir.join("build/keep.o").is_file());
    assert!(inc_dir.join(".x8.yml").is_file());
    assert!(inc_dir.join(GEN_STAMP_FILENAME).is_file());
    assert!(inc_dir.join(TREE_STATE_FILENAME).is_file());
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        expected_clean_oracle(&tree, "v1")
    );

    // PR 5: `chmod +x` on `Tools/helper.sh` (identical bytes, 0o644 -> 0o755) -> MUST update mode & RE-RUN `gen.sh`!
    let helper_bytes = tree.get("Tools/helper.sh").unwrap().0.clone();
    tree.insert("Tools/helper.sh".into(), (helper_bytes, 0o755));
    let (rep5, ran5) = sync_and_gen(&tree);
    assert!(
        ran5,
        "chmod +x MUST change structural stamp and re-run project_generator"
    );
    assert_eq!(count_runs(), 4);
    #[cfg(unix)]
    {
        assert_eq!(
            rep5.files_written, 0,
            "bytes matched so chmod updates permissions in place"
        );
        assert_eq!(rep5.permissions_updated, 1);
        assert_eq!(
            file_mtime_and_mode(&inc_dir.join("Tools/helper.sh")).1,
            0o755
        );
    }
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        expected_clean_oracle(&tree, "v1")
    );

    // PR 6: Edit `project.yml` -> MUST RE-RUN `project_generator`!
    tree.insert(
        "project.yml".into(),
        (
            b"name: DemoApp\noptions:\n  deploymentTarget: 19.0\n".to_vec(),
            0o644,
        ),
    );
    let (_, ran6) = sync_and_gen(&tree);
    assert!(ran6, "editing project.yml MUST re-run project_generator");
    assert_eq!(count_runs(), 5);
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        expected_clean_oracle(&tree, "v1")
    );

    // PR 7: Edit `scripts/gen.sh` itself -> MUST RE-RUN `project_generator`!
    tree.insert(
        "scripts/gen.sh".into(),
        (make_gen_script("v2-updated-gen"), 0o755),
    );
    let (_, ran7) = sync_and_gen(&tree);
    assert!(
        ran7,
        "editing referenced scripts/gen.sh MUST re-run project_generator"
    );
    assert_eq!(count_runs(), 6);
    assert_eq!(
        snapshot_effective_workspace(&inc_dir),
        run_clean_oracle(&tree)
    );

    // PR 8: Edit `Config/Base.xcconfig` -> MUST RE-RUN `project_generator`!
    tree.insert(
        "Config/Base.xcconfig".into(),
        (
            b"SWIFT_VERSION = 6.0\nOTHER_SWIFT_FLAGS = -DPROD\n".to_vec(),
            0o644,
        ),
    );
    let (_, ran8) = sync_and_gen(&tree);
    assert!(ran8, "editing *.xcconfig MUST re-run project_generator");
    assert_eq!(count_runs(), 7);

    // PR 9: Stale/deleted `.xcloom-tree-state.json` self-heals via disk SHA-256 without rewriting files or mtime!
    let (app_mtime_before, _) = file_mtime_and_mode(&inc_dir.join("Sources/App.swift"));
    fs::remove_file(inc_dir.join(TREE_STATE_FILENAME)).unwrap();
    let (rep9, ran9) = sync_and_gen(&tree);
    assert!(
        !ran9,
        "unchanged tree after state-file removal must still skip project_generator"
    );
    assert_eq!(
        rep9.files_written, 0,
        "disk SHA-256 fallback must avoid rewriting matching files"
    );
    assert_eq!(rep9.content_hash_hits, tree.len());
    assert_eq!(
        file_mtime_and_mode(&inc_dir.join("Sources/App.swift")).0,
        app_mtime_before
    );

    // PR 10: Missing `App.xcodeproj/project.pbxproj` forces regeneration even when `.xcloom-gen-stamp` matches!
    fs::remove_dir_all(inc_dir.join("App.xcodeproj")).unwrap();
    let (_, ran10) = sync_and_gen(&tree);
    assert!(
        ran10,
        "missing .xcodeproj/project.pbxproj must force project_generator to run"
    );
    assert_eq!(count_runs(), 8);
    assert!(inc_dir.join("App.xcodeproj/project.pbxproj").is_file());
}

#[test]
fn fallback_config_precedence_path_traversal_and_zero_trust() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let worker_work_dir = tmp.path().join("worker-work");
    let fb_dir = worker_work_dir.join("fallback-configs");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&fb_dir).unwrap();

    fs::write(
        fb_dir.join("default.json"),
        serde_json::to_vec(&json!({
            "scheme": "DefaultFallbackScheme",
            "build_only_settings": { "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEFAULT_FB" }
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. Only `default.json` present -> selects `default.json`
    let (c_def, p_def) =
        load_repo_or_fallback_config(&src_dir, &worker_work_dir, "repo-a", "slot-1")
            .unwrap()
            .unwrap();
    assert_eq!(c_def.scheme, "DefaultFallbackScheme");
    assert_eq!(p_def.unwrap().file_name().unwrap(), "default.json");

    // 2. `<slot_id>.json` beats `default.json`
    fs::write(
        fb_dir.join("slot-1.json"),
        serde_json::to_vec(&json!({
            "scheme": "SlotFallbackScheme",
            "build_only_settings": { "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "SLOT_FB" }
        }))
        .unwrap(),
    )
    .unwrap();
    let (c_slot, p_slot) =
        load_repo_or_fallback_config(&src_dir, &worker_work_dir, "repo-a", "slot-1")
            .unwrap()
            .unwrap();
    assert_eq!(c_slot.scheme, "SlotFallbackScheme");
    assert_eq!(p_slot.unwrap().file_name().unwrap(), "slot-1.json");

    // 3. `<repo_id>.json` beats `<slot_id>.json` and `default.json`
    fs::write(
        fb_dir.join("repo-a.json"),
        serde_json::to_vec(&json!({
            "scheme": "RepoFallbackScheme",
            "project_generator": "scripts/gen.sh",
            "build_only_settings": { "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "REPO_FB" }
        }))
        .unwrap(),
    )
    .unwrap();
    let (c_repo, p_repo) =
        load_repo_or_fallback_config(&src_dir, &worker_work_dir, "repo-a", "slot-1")
            .unwrap()
            .unwrap();
    assert_eq!(c_repo.scheme, "RepoFallbackScheme");
    assert_eq!(p_repo.unwrap().file_name().unwrap(), "repo-a.json");

    // 4. `.xcloom.json` in `src_dir` beats all fallback configs (`fallback_path == None`)
    fs::write(
        src_dir.join(".xcloom.json"),
        serde_json::to_vec(&json!({ "scheme": "InRepoScheme" })).unwrap(),
    )
    .unwrap();
    let (c_inrepo, p_inrepo) =
        load_repo_or_fallback_config(&src_dir, &worker_work_dir, "repo-a", "slot-1")
            .unwrap()
            .unwrap();
    assert_eq!(c_inrepo.scheme, "InRepoScheme");
    assert!(p_inrepo.is_none());
    fs::remove_file(src_dir.join(".xcloom.json")).unwrap();

    // 5. Path traversal `../../outside` in `repo_id` or `slot_id` is neutralized (never reads outside `fallback-configs/`)
    fs::write(
        worker_work_dir.join("outside.json"),
        serde_json::to_vec(&json!({ "scheme": "EscapedScheme" })).unwrap(),
    )
    .unwrap();
    let (c_trav, _) =
        load_repo_or_fallback_config(&src_dir, &worker_work_dir, "../outside", "../../outside")
            .unwrap()
            .unwrap();
    assert_eq!(c_trav.scheme, "DefaultFallbackScheme");

    // 6. Zero-trust validations apply uniformly to fallback configs on untrusted signing workers!
    assert!(
        validate_repo_config_zero_trust(
            &c_repo,
            "build",
            true,
            WorkerRole::Auto,
            &[],
            false,
            "slot-1"
        )
        .is_err(),
        "fallback config with project_generator must be blocked on untrusted signing worker"
    );
    assert!(
        validate_repo_config_zero_trust(
            &c_repo,
            "build",
            false,
            WorkerRole::CompileOnly,
            &[],
            false,
            "slot-1"
        )
        .is_ok(),
        "compile-only worker allows project_generator"
    );

    let mut malicious_fb = XCLoomRepoConfig::default();
    malicious_fb.build_only_settings.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "-load-plugin-executable /tmp/evil#Macro".into(),
    );
    assert!(resolve_xcode_extra_settings_for_job(
        Some(&malicious_fb),
        "build",
        "202611180900",
        "",
        None,
        true,
        WorkerRole::Auto,
        &[],
        false,
        "slot-1",
    )
    .is_err());
}

#[test]
fn compile_current_project_version_invariance_with_and_without_config() {
    let mut cfg = XCLoomRepoConfig::default();
    cfg.build_only_settings
        .insert("ENABLE_TESTING_SEARCH_PATHS".into(), "YES".into());

    // 1. With `Some(cfg)` and `mode == "build"`, `CURRENT_PROJECT_VERSION` defaults to `"1"` (never timestamp!)
    let s_build_1 = resolve_xcode_extra_settings_for_job(
        Some(&cfg),
        "build",
        "202611180901",
        "TEAM123",
        None,
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "slot1",
    )
    .unwrap();
    let s_build_2 = resolve_xcode_extra_settings_for_job(
        Some(&cfg),
        "build",
        "202611181259",
        "TEAM123",
        None,
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "slot1",
    )
    .unwrap();
    assert_eq!(
        s_build_1, s_build_2,
        "mode=build settings must be 100% timestamp-invariant"
    );
    assert!(s_build_1.contains(&"CURRENT_PROJECT_VERSION=1".to_string()));
    assert!(s_build_1.contains(&"ENABLE_TESTING_SEARCH_PATHS=YES".to_string()));

    // 2. Explicit `CURRENT_PROJECT_VERSION` in `build_only_settings` or `build_settings` is respected
    let mut cfg_explicit = cfg.clone();
    cfg_explicit
        .build_only_settings
        .insert("CURRENT_PROJECT_VERSION".into(), "77".into());
    let s_explicit = resolve_xcode_extra_settings_for_job(
        Some(&cfg_explicit),
        "build",
        "202611180901",
        "",
        None,
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "slot1",
    )
    .unwrap();
    assert!(s_explicit.contains(&"CURRENT_PROJECT_VERSION=77".to_string()));

    // 3. Without config (`None`), ALL modes (`build`, `archive`, `testflight`) emit `CURRENT_PROJECT_VERSION=1`!
    for mode in ["build", "archive", "testflight"] {
        let s_none = resolve_xcode_extra_settings_for_job(
            None,
            mode,
            "202611180930",
            "TEAM999",
            None,
            false,
            WorkerRole::CompileOnly,
            &[],
            false,
            "slot1",
        )
        .unwrap();
        assert!(
            s_none.contains(&"CURRENT_PROJECT_VERSION=1".to_string()),
            "mode={mode} without .xcloom.json must emit CURRENT_PROJECT_VERSION=1, got {s_none:?}"
        );
    }
}

#[tokio::test]
async fn sync_source_from_manifest_http_end_to_end_idempotency() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let b1 = b"import Foundation\npub let version = 1\n".to_vec();
    let b2 = b"#!/bin/sh\necho build\n".to_vec();
    let h1 = hex::encode(Sha256::digest(&b1));
    let h2 = hex::encode(Sha256::digest(&b2));
    let batch =
        encode_blob_batch(&[(h1.clone(), b1.clone()), (h2.clone(), b2.clone())], 1).unwrap();
    let manifest_bytes = serde_json::to_vec(&json!([
        { "path": "Sources/Core.swift", "sha256": h1, "size": b1.len(), "mode": 0o644 },
        { "path": "scripts/tool.sh", "sha256": h2, "size": b2.len(), "mode": 0o755 }
    ]))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mf_srv = manifest_bytes.clone();
    let batch_srv = batch.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mf = mf_srv.clone();
            let bt = batch_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/manifest ") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        mf.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&mf).await;
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-xcloom-vxb1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bt.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&bt).await;
                }
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let blob_cache = tmp.path().join("blobs");
    let dst = tmp.path().join("src");
    let http = xcloom_core::http_client::loopback_client();
    let url = format!("http://{addr}");

    let pass1 = sync_source_from_manifest(&http, &url, "tok", "job1", &blob_cache, &dst)
        .await
        .unwrap();
    assert_eq!(pass1.total_files, 2);
    assert_eq!(pass1.files_written, 2);
    let mtime_before = file_mtime_and_mode(&dst.join("Sources/Core.swift")).0;

    let pass2 = sync_source_from_manifest(&http, &url, "tok", "job1", &blob_cache, &dst)
        .await
        .unwrap();
    assert_eq!(
        pass2.files_written, 0,
        "f(f(x)) must write 0 files on second pass"
    );
    assert_eq!(pass2.stat_cache_hits, 2);
    assert_eq!(
        file_mtime_and_mode(&dst.join("Sources/Core.swift")).0,
        mtime_before
    );

    srv.abort();
}

#[test]
fn case_only_rename_preserves_file_and_updates_directory_casing() {
    let tmp = tempfile::tempdir().unwrap();
    let blob_cache = tmp.path().join("blobs");
    let dst = tmp.path().join("src");

    let body = b"struct ViewModel {}\n";
    let s1 = vec![store_blob_and_spec(
        &blob_cache,
        "Sources/ViewModel.swift",
        body,
        0o644,
    )];
    sync_tree_from_blob_cache_specs(&s1, &blob_cache, &dst).unwrap();

    // Commit 2 renames `Sources/ViewModel.swift` -> `Sources/viewmodel.swift` (case-only rename!)
    let s2 = vec![store_blob_and_spec(
        &blob_cache,
        "Sources/viewmodel.swift",
        body,
        0o644,
    )];
    sync_tree_from_blob_cache_specs(&s2, &blob_cache, &dst).unwrap();

    assert!(
        dst.join("Sources/viewmodel.swift").is_file(),
        "case-only rename must never delete shared APFS inode"
    );
    assert_eq!(fs::read(dst.join("Sources/viewmodel.swift")).unwrap(), body);
    let on_disk_names: Vec<String> = fs::read_dir(dst.join("Sources"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(on_disk_names, vec!["viewmodel.swift".to_string()]);

    // Subsequent sync is idempotent (0 writes)
    let rep3 = sync_tree_from_blob_cache_specs(&s2, &blob_cache, &dst).unwrap();
    assert_eq!(rep3.files_written, 0);
    assert_eq!(rep3.stat_cache_hits, 1);
}

proptest! {
    #![proptest_config(prop_config_48())]

    /// Differential Workspace Equivalence across randomized multi-PR commit sequences:
    /// compares incremental `.xcloom-tree-state.json` + `.xcloom-gen-stamp` against a naive fresh
    /// clean checkout on every commit.
    #[test]
    fn prop_differential_multi_pr_workspace_equivalence(
        ops in prop::collection::vec(pr_commit_op_strategy(), 1..=10)
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let blob_cache = shared_prop_blob_cache();
        let inc_dir = tmp.path().join("inc");
        let clean_dir = tmp.path().join("clean");

        let mut tree: BTreeMap<String, (Vec<u8>, u32)> = BTreeMap::new();
        tree.insert(
            "project.yml".into(),
            (b"name: App\ntarget_ios: 17\n".to_vec(), 0o644),
        );
        tree.insert(
            "Sources/File0.swift".into(),
            (b"public struct File0 { public let v = 0 }\n".to_vec(), 0o644),
        );
        tree.insert(
            "Sources/File1.swift".into(),
            (b"public struct File1 { public let v = 0 }\n".to_vec(), 0o644),
        );

        // Initial baseline commit
        let init_specs: Vec<ManifestFileSpec> = tree
            .iter()
            .map(|(p, (b, m))| store_blob_and_spec(blob_cache, p, b, *m))
            .collect();
        sync_tree_from_blob_cache_specs(&init_specs, blob_cache, &inc_dir).unwrap();
        let init_ran = run_or_skip_project_generator_with(
            &inc_dir,
            "scripts/gen.sh",
            "",
            "App.xcodeproj",
            |cwd, _| synthesize_pbxproj(cwd),
        )
        .unwrap();
        prop_assert!(init_ran);

        let mut prev_stamp = compute_project_generator_stamp(&inc_dir, "scripts/gen.sh").unwrap();
        let mut last_inc_snap = BTreeMap::new();
        for op in ops {
            let prev_tree = tree.clone();
            let mut prev_swift_mtimes: BTreeMap<String, (i64, i64)> = BTreeMap::new();
            for rel in prev_tree.keys() {
                if rel.ends_with(".swift") {
                    prev_swift_mtimes.insert(rel.clone(), file_mtime_and_mode(&inc_dir.join(rel)).0);
                }
            }

            enum ExpectedGen {
                MustSkip,
                MustRun,
            }
            let expected_gen = match op {
                PrCommitOp::EditExistingSwift { slot, rev } => {
                    let swift_keys: Vec<String> =
                        tree.keys().filter(|k| k.ends_with(".swift")).cloned().collect();
                    let target = &swift_keys[slot % swift_keys.len()];
                    let cur_mode = tree[target].1;
                    let new_body = format!("public struct Edited {{ public let rev = {rev} }}\n").into_bytes();
                    tree.insert(target.clone(), (new_body, cur_mode));
                    ExpectedGen::MustSkip
                }
                PrCommitOp::AddNewSwift { slot, rev } => {
                    let rel = format!("Sources/Extra_{slot}.swift");
                    let existed = tree.contains_key(&rel);
                    let mode = tree.get(&rel).map(|x| x.1).unwrap_or(0o644);
                    tree.insert(
                        rel,
                        (format!("public enum Extra{slot} {{ case r{rev} }}\n").into_bytes(), mode),
                    );
                    if existed {
                        ExpectedGen::MustSkip
                    } else {
                        ExpectedGen::MustRun
                    }
                }
                PrCommitOp::DeleteSwift { slot } => {
                    let rel = format!("Sources/Extra_{slot}.swift");
                    if tree.remove(&rel).is_some() {
                        ExpectedGen::MustRun
                    } else {
                        ExpectedGen::MustSkip
                    }
                }
                PrCommitOp::ChmodToggleExec { slot } => {
                    let keys: Vec<String> = tree.keys().cloned().collect();
                    let target = &keys[slot % keys.len()];
                    let (bytes, old_mode) = tree.get(target).unwrap().clone();
                    let new_mode = if (old_mode & 0o111) == 0 { 0o755 } else { 0o644 };
                    tree.insert(target.clone(), (bytes, new_mode));
                    ExpectedGen::MustRun
                }
                PrCommitOp::EditProjectYml { target_ios } => {
                    let cur_mode = tree.get("project.yml").map(|(_, m)| *m).unwrap_or(0o644);
                    let new_yml = format!("name: App\ntarget_ios: {target_ios}\n").into_bytes();
                    let changed = tree
                        .get("project.yml")
                        .map(|(b, m)| b != &new_yml || *m != cur_mode)
                        .unwrap_or(true);
                    tree.insert("project.yml".into(), (new_yml, cur_mode));
                    if changed {
                        ExpectedGen::MustRun
                    } else {
                        ExpectedGen::MustSkip
                    }
                }
            };

            let specs: Vec<ManifestFileSpec> = tree
                .iter()
                .map(|(p, (b, m))| store_blob_and_spec(blob_cache, p, b, *m))
                .collect();
            sync_tree_from_blob_cache_specs(&specs, blob_cache, &inc_dir).unwrap();

            let new_stamp = compute_project_generator_stamp(&inc_dir, "scripts/gen.sh").unwrap();
            let ran = run_or_skip_project_generator_with(
                &inc_dir,
                "scripts/gen.sh",
                "",
                "App.xcodeproj",
                |cwd, _| synthesize_pbxproj(cwd),
            )
            .unwrap();

            match expected_gen {
                ExpectedGen::MustSkip => {
                    prop_assert_eq!(&new_stamp, &prev_stamp);
                    prop_assert!(!ran, "expected project_generator to be SKIPPED");
                }
                ExpectedGen::MustRun => {
                    prop_assert_ne!(&new_stamp, &prev_stamp);
                    prop_assert!(ran, "expected project_generator to RE-RUN");
                }
            }

            // Unchanged `.swift` files (identical bytes and mode) MUST retain exact `(mtime_sec, mtime_nsec)`.
            for (rel, (cur_bytes, cur_mode)) in &tree {
                if rel.ends_with(".swift")
                    && let Some((old_bytes, old_mode)) = prev_tree.get(rel)
                        && old_bytes == cur_bytes && old_mode == cur_mode {
                            let cur_mtime = file_mtime_and_mode(&inc_dir.join(rel)).0;
                            prop_assert_eq!(
                                cur_mtime,
                                prev_swift_mtimes[rel],
                                "unchanged swift file {} lost mtime",
                                rel
                            );
                        }
            }

            // Full workspace (files, bytes, POSIX modes, and generated `App.xcodeproj/project.pbxproj`)
            // MUST match naive clean checkout 100%!
            let inc_snap = snapshot_effective_workspace(&inc_dir);
            let expected_snap = expected_clean_checkout_in_memory(&tree);
            prop_assert_eq!(&inc_snap, &expected_snap);
            // Refresh `prev_stamp` after generation, matching line 994: the generator stamp
            // hashes generated `project.pbxproj` contents, so a `MustRun` step updates the
            // on-disk stamp written by `run_or_skip_project_generator_with`.
            prev_stamp = compute_project_generator_stamp(&inc_dir, "scripts/gen.sh").unwrap();
            last_inc_snap = inc_snap;
        }
        let final_clean = materialize_naive_clean_checkout(&clean_dir, &tree);
        prop_assert_eq!(last_inc_snap, final_clean);
    }

    /// Property 1: `VXB1` batch codec (`encode_blob_batch` <-> `decode_blob_batch`) arbitrary round-trip.
    #[test]
    fn prop_vxb1_batch_codec_roundtrip_and_tamper_guard(
        blobs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=1024), 0..=16),
        zstd_level in 1i32..=5i32,
    ) {
        let items: Vec<(String, Vec<u8>)> = blobs
            .into_iter()
            .map(|data| (hex::encode(Sha256::digest(&data)), data))
            .collect();
        let compressed = encode_blob_batch(&items, zstd_level).unwrap();
        let decoded = decode_blob_batch(&compressed).unwrap();
        prop_assert_eq!(&decoded, &items);

        // Any digest mismatch must fail closed during decode
        if let Some((orig_hash, payload)) = items.first() {
            let mut flipped_byte = u8::from_str_radix(&orig_hash[0..2], 16).unwrap() ^ 0xFF;
            if flipped_byte == u8::from_str_radix(&orig_hash[0..2], 16).unwrap() {
                flipped_byte ^= 0x01;
            }
            let bad_hash = format!("{flipped_byte:02x}{}", &orig_hash[2..]);
            let bad_frame = encode_blob_batch(&[(bad_hash, payload.clone())], 1).unwrap();
            prop_assert!(decode_blob_batch(&bad_frame).is_err());
        }
    }

    /// Property 2: `plist_ext` (`read_plist_preserving_format` <-> `write_plist_with_format`)
    /// XML & Binary format-preserving round-trip.
    #[test]
    fn prop_plist_ext_xml_and_binary_format_preserving_roundtrip(
        bundle_id in "[a-z]{2,8}\\.[a-z0-9]{2,10}\\.[a-z0-9-]{2,10}",
        display_name in "[A-Za-z0-9 <>&\"'_\\-]{1,32}",
        build_ver in 1i64..=999_999i64,
        flag in any::<bool>(),
        raw_data in prop::collection::vec(any::<u8>(), 0..=128),
        arr_items in prop::collection::vec("[A-Za-z0-9_.-]{1,12}", 0..=6),
        is_binary in any::<bool>(),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let plist_path = tmp.path().join("Info.plist");

        let mut nested = Dictionary::new();
        nested.insert("Flag".into(), PlistValue::Boolean(flag));
        nested.insert("BuildInt".into(), PlistValue::Integer(build_ver.into()));

        let mut dict = Dictionary::new();
        dict.insert("CFBundleIdentifier".into(), PlistValue::String(bundle_id));
        dict.insert("CFBundleDisplayName".into(), PlistValue::String(display_name));
        dict.insert("PayloadBytes".into(), PlistValue::Data(raw_data));
        dict.insert(
            "Schemes".into(),
            PlistValue::Array(arr_items.into_iter().map(PlistValue::String).collect()),
        );
        dict.insert("NestedMeta".into(), PlistValue::Dictionary(nested));

        let fmt = if is_binary { PlistFormat::Binary } else { PlistFormat::Xml };
        write_plist_with_format(&plist_path, &dict, fmt).unwrap();

        let raw_on_disk = fs::read(&plist_path).unwrap();
        if is_binary {
            prop_assert!(raw_on_disk.starts_with(b"bplist00"));
        } else {
            prop_assert!(raw_on_disk.starts_with(b"<?xml"));
        }

        let (read_dict, detected_fmt) = read_plist_preserving_format(&plist_path).unwrap();
        prop_assert_eq!(detected_fmt, fmt);
        prop_assert_eq!(&read_dict, &dict);

        // Second round-trip using detected format preserves both format and content
        let plist_path_2 = tmp.path().join("Info2.plist");
        write_plist_with_format(&plist_path_2, &read_dict, detected_fmt).unwrap();
        let (read_dict_2, detected_fmt_2) = read_plist_preserving_format(&plist_path_2).unwrap();
        prop_assert_eq!(detected_fmt_2, fmt);
        prop_assert_eq!(read_dict_2, dict);
    }

    /// Property 3: Zero-trust obfuscation lexer invariant (`contains_compiler_plugin_or_macro_flag`
    /// & `validate_repo_xcode_setting`).
    #[test]
    fn prop_zero_trust_obfuscation_lexer_invariant(
        wrapper_idx in 0usize..8usize,
        payload_idx in 0usize..10usize,
        quote_choice in 0usize..3usize,
        upper_case in any::<bool>(),
        safe_sym in "[A-Z][A-Z0-9_]{1,12}",
        rpath_sub in "[A-Za-z0-9_/-]{1,16}",
    ) {
        let wrappers = [
            "",
            "-Xfrontend=",
            "-Xcc=",
            "-Xclang=",
            "-Xswiftc=",
            "-Xlinker=",
            "-Wl,",
            "-Xswiftc=-Wl,",
        ];
        let dangerous_payloads = [
            "@injected.rsp",
            "@/tmp/flags.args",
            "-load-plugin-executable",
            "-load-plugin-library",
            "-external-plugin-path",
            "-plugin-path",
            "-in-process-plugin-server-path",
            "-external-plugin-server-path",
            "-fplugin=/tmp/p.dylib",
            "-skipMacroValidation",
        ];

        let raw_payload = if upper_case {
            dangerous_payloads[payload_idx].to_ascii_uppercase()
        } else {
            dangerous_payloads[payload_idx].to_string()
        };
        let quoted_payload = match quote_choice {
            1 => format!("\"{raw_payload}\""),
            2 => format!("'{raw_payload}'"),
            _ => raw_payload,
        };
        let combined = format!("-D{safe_sym} {}{quoted_payload} -Osize", wrappers[wrapper_idx]);

        prop_assert!(
            contains_compiler_plugin_or_macro_flag("OTHER_SWIFT_FLAGS", &combined),
            "obfuscated dangerous flag escaped lexer: {combined}"
        );
        prop_assert!(
            validate_repo_xcode_setting(
                true,
                WorkerRole::Auto,
                &[],
                false,
                "untrusted-slot",
                "build_settings",
                "OTHER_SWIFT_FLAGS",
                &combined,
            )
            .is_err()
        );
        // CompileOnly workers and explicitly trusted slots still allow custom flags cleanly
        prop_assert!(
            validate_repo_xcode_setting(
                false,
                WorkerRole::CompileOnly,
                &[],
                false,
                "untrusted-slot",
                "build_settings",
                "OTHER_SWIFT_FLAGS",
                &combined,
            )
            .is_ok()
        );

        // Legitimate Apple `@rpath` / `@executable_path` / `@loader_path` flags must NEVER false-positive
        let clean_flags = format!(
            "-D{safe_sym} -Wl,-rpath,@executable_path/{rpath_sub} -rpath @loader_path/{rpath_sub} -install_name @rpath/{rpath_sub}"
        );
        prop_assert!(
            !contains_compiler_plugin_or_macro_flag("OTHER_LDFLAGS", &clean_flags),
            "legitimate Apple rpath flag falsely blocked: {clean_flags}"
        );
        prop_assert!(
            validate_repo_xcode_setting(
                true,
                WorkerRole::Auto,
                &[],
                false,
                "untrusted-slot",
                "build_settings",
                "OTHER_LDFLAGS",
                &clean_flags,
            )
            .is_ok()
        );
    }

    /// Property 4: `sync_source_from_manifest` (`sync_tree_from_blob_cache_specs`) idempotency:
    /// `f(f(x))` writes 0 files on the second pass and preserves exact `(mtime_sec, mtime_nsec, mode)`.
    #[test]
    fn prop_sync_source_from_manifest_idempotency(
        entries in prop::collection::btree_map(
            (0usize..4usize, "[a-z][a-z0-9_]{0,10}"),
            (prop::collection::vec(any::<u8>(), 0..=256), prop_oneof![Just(0o644u32), Just(0o755u32), Just(0o444u32)]),
            1..=12,
        )
    ) {
        let subdirs = ["Sources", "Sources/UI", "Resources", "scripts"];
        let tmp = tempfile::tempdir().unwrap();
        let blob_cache = tmp.path().join("blobs");
        let dst = tmp.path().join("src");

        let mut specs = Vec::with_capacity(entries.len());
        for ((dir_idx, stem), (bytes, mode)) in &entries {
            let rel = format!("{}/{stem}.swift", subdirs[*dir_idx]);
            specs.push(store_blob_and_spec(&blob_cache, &rel, bytes, *mode));
        }

        // First pass: materializes all files and writes `.xcloom-tree-state.json`
        let rep1 = sync_tree_from_blob_cache_specs(&specs, &blob_cache, &dst).unwrap();
        prop_assert_eq!(rep1.total_files, specs.len());
        prop_assert_eq!(rep1.files_written, specs.len());

        let mut snap1 = BTreeMap::new();
        for sp in &specs {
            let p = dst.join(&sp.path);
            snap1.insert(sp.path.clone(), (file_mtime_and_mode(&p), fs::read(&p).unwrap()));
        }

        // Second pass `f(f(x))`: MUST write 0 files, update 0 permissions, and hit stat cache on all files!
        let rep2 = sync_tree_from_blob_cache_specs(&specs, &blob_cache, &dst).unwrap();
        prop_assert_eq!(rep2.files_written, 0, "second sync pass must write 0 files");
        prop_assert_eq!(rep2.permissions_updated, 0);
        prop_assert_eq!(rep2.content_hash_hits, 0);
        prop_assert_eq!(rep2.stat_cache_hits, specs.len());

        for sp in &specs {
            let p = dst.join(&sp.path);
            let cur = (file_mtime_and_mode(&p), fs::read(&p).unwrap());
            prop_assert_eq!(&cur, &snap1[&sp.path]);
        }
    }
}
