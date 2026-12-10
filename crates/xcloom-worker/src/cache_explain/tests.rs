use super::decoder::tree_v1_named_ref;
use super::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const LOG: &str = "Build description signature: abc\n\
\n\
SwiftExplicitDependencyGeneratePcm arm64 /DD/SDKExplicitPrecompiledModules/SwiftShims-CURYM6FLRAPGMXWEEHZK0LWHM.pcm\n\
note: local cache miss for key: llvmcas://00aa\n\
note: replay cache miss\n\
Cache miss\n\
\n\
SwiftCompile normal arm64 Compiling\\ A.swift /W/Core/A.swift (in target 'Core' from project 'App')\n\
note: Local cache miss for key: llvmcas://0b01 (in target 'Core' from project 'App')\n\
Cache miss\n\
\n\
SwiftCompile normal arm64 /W/Core/A.swift (in target 'Core' from project 'App')\n\
cd /W\n\
builtin-SwiftPerFileCompile A.swift\n\
\n\
SwiftCompile normal arm64 Compiling\\ B.swift /W/Core/B.swift (in target 'Core' from project 'App')\n\
Cache hit\n\
\n\
CompileC /DD/x/c.o /W/Legacy/c.c normal arm64 c com.apple.compilers.llvm.clang.1_0.compiler (in target 'Legacy' from project 'App')\n\
cd /W\n\
/usr/bin/clang -x c\n\
note: replayed cache hit: llvmcas://0c02\n\
Cache hit\n\
\n\
Ld /DD/Products/App.app/App normal (in target 'App' from project 'App')\n\
cd /W\n\
\n\
PhaseScriptExecution Stamp\\ build\\ info /DD/Script-1.sh (in target 'App' from project 'App')\n\
cd /W\n\
\n\
SwiftDriverJobDiscovery normal arm64 Compiling B.swift (in target 'Core' from project 'App')\n\
\n\
** BUILD SUCCEEDED **\n\
\n\
Build Timing Summary\n\
\n\
SwiftCompile (2 tasks) | 3.500 seconds\n\
\n\
Ld (1 task) | 0.400 seconds\n\
\n\
PhaseScriptExecution (1 task) | 0.100 seconds\n\
\n\
** BUILD SUCCEEDED ** [4.1 sec]\n";

#[test]
fn parses_blocks_cache_outcomes_keys_and_timing() {
    let p = parse_xcodebuild_log(LOG);
    assert_eq!(p.hits(), 2);
    assert_eq!(p.misses(), 2);
    let kinds: Vec<&str> = p.tasks.iter().map(|t| t.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "SwiftExplicitDependencyGeneratePcm",
            "SwiftCompile",
            "SwiftCompile",
            "SwiftCompile",
            "CompileC",
            "Ld",
            "PhaseScriptExecution",
            "SwiftDriverJobDiscovery"
        ]
    );
    assert_eq!(p.tasks[0].key.as_deref(), Some("llvmcas://00aa"));
    assert_eq!(p.tasks[1].key.as_deref(), Some("llvmcas://0b01"));
    assert_eq!(p.tasks[1].target.as_deref(), Some("Core"));
    assert_eq!(p.tasks[4].key.as_deref(), Some("llvmcas://0c02"));
    // cache-query pseudo blocks and driver bookkeeping are not separate tasks
    assert_eq!(p.executed_tasks(), 5);
    assert_eq!(p.timing.len(), 3);
    assert_eq!(
        p.timing[0],
        TimingRow {
            kind: "SwiftCompile".into(),
            tasks: 2,
            seconds: 3.5
        }
    );
    assert_eq!(
        primary_source(&p.tasks[1]),
        Some(PathBuf::from("/W/Core/A.swift"))
    );
    assert_eq!(
        primary_source(&p.tasks[4]),
        Some(PathBuf::from("/W/Legacy/c.c"))
    );
}

#[test]
fn parses_plugin_keys_and_outcome_lines_printed_before_the_header() {
    let log = "Cache hit\n\
SwiftCompile normal arm64 Compiling\\ Op.swift /W/Ops/Op.swift (in target 'Ops' from project 'dep')\n\
note: Local cache found for key: 0~uqXgDJKs-l2Y_Cxk6F9V== (in target 'Ops' from project 'dep')\n\
note: Using CAS output object: 0~hbFSkLteEzByPoeGzcO== (in target 'Ops' from project 'dep')\n\
note: Replay cache hit (in target 'Ops' from project 'dep')\n\
\n\
SwiftCompile normal arm64 Compiling\\ M.swift /W/M.swift (in target 'M' from project 'dep')\n\
note: Local cache miss for key: 0~CtUm8ftw== (in target 'M' from project 'dep')\n\
Cache miss\n";
    let p = parse_xcodebuild_log(log);
    assert_eq!((p.hits(), p.misses()), (1, 1));
    assert_eq!(p.tasks[0].key.as_deref(), Some("0~uqXgDJKs-l2Y_Cxk6F9V=="));
    assert_eq!(p.tasks[1].key.as_deref(), Some("0~CtUm8ftw=="));
    assert_eq!(p.tasks[0].target.as_deref(), Some("Ops"));
}

#[test]
fn identities_ignore_worktree_derived_data_and_pcm_context_hashes() {
    let r1 = Roots::new(
        Path::new("/x/wt1"),
        Path::new("/c/dd/wt1-1"),
        Path::new("/c"),
    );
    let r2 = Roots::new(
        Path::new("/x/wt2"),
        Path::new("/c/dd/wt2-2"),
        Path::new("/c"),
    );
    let mk = |s: &str| TaskBlock {
        kind: "SwiftCompile".into(),
        subject: s.into(),
        target: Some("Core".into()),
        project: Some("App".into()),
        cache_hit: Some(false),
        key: None,
    };
    assert_eq!(
        task_identity(&mk("SwiftCompile normal arm64 /x/wt1/Core/A.swift"), &r1),
        task_identity(&mk("SwiftCompile normal arm64 /x/wt2/Core/A.swift"), &r2)
    );
    assert_eq!(
        task_identity(
            &mk("Gen /c/dd/wt1-1/M/Foo-3YQ1V9Y1P059ISULEVNF9A8X.pcm"),
            &r1
        ),
        task_identity(
            &mk("Gen /c/dd/wt2-2/M/Foo-AAAAAAAAAAAAAAAAAAAAAAAAA.pcm"),
            &r2
        )
    );
    assert_eq!(r1.root_in("-I/c/dd/wt1-1/x"), Some("$DD"));
}

#[test]
fn command_line_delta_ignores_cas_ids_and_counts_duplicates() {
    let a: Vec<String> = ["-frontend", "-c", "/w1/a.swift", "-I", "llvmcas://1"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let b: Vec<String> = ["-frontend", "-c", "/w2/a.swift", "-I", "llvmcas://2", "-DX"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let (removed, added) = command_line_delta(&a, &b);
    assert_eq!(removed, vec!["/w1/a.swift".to_string()]);
    assert_eq!(added, vec!["-DX".to_string(), "/w2/a.swift".to_string()]);
    // Plugin-CAS ids (`0~<base64url>`) are content references too.
    let p: Vec<String> = [
        "-clang-include-tree-filelist",
        "0~Pn66bwhECsc2BnP69eaD_reaRwy86rw==",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let q: Vec<String> = [
        "-clang-include-tree-filelist",
        "0~0vcW1jXsuuKZxuRWnns2VOnis3W-hG2p==",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(command_line_delta(&p, &q), (vec![], vec![]));
    // ... also when the option and the id share one element.
    let p1 = vec!["-clang-include-tree-filelist 0~Pn66bwhECsc2BnP69eaD_reaRwy86rw==".to_string()];
    let q1 = vec!["-clang-include-tree-filelist 0~0vcW1jXsuuKZxuRWnns2VOnis3W-hG2p==".to_string()];
    assert_eq!(command_line_delta(&p1, &q1), (vec![], vec![]));
    assert_eq!(
        mask_cas_object_ids("-fmodule-file=llvmcas://ab12"),
        "-fmodule-file=<cas-id>"
    );
    assert!(
        !is_cas_object_id("-O")
            && !is_cas_object_id("a~b")
            && !is_cas_object_id("~/x/y/z/w/v/u/t/s")
    );
}

fn put_obj(l1: &Path, id: &str, data: &[u8], refs: &[&str]) {
    let shard = &id[..2];
    fs::create_dir_all(l1.join("raw").join(shard)).unwrap();
    fs::create_dir_all(l1.join("refs").join(shard)).unwrap();
    fs::write(l1.join("raw").join(shard).join(id), data).unwrap();
    let mut r = (refs.len() as u64).to_be_bytes().to_vec();
    for x in refs {
        let b = hex::decode(x).unwrap();
        r.extend_from_slice(&(b.len() as u64).to_be_bytes());
        r.extend_from_slice(&b);
    }
    fs::write(l1.join("refs").join(shard).join(id), r).unwrap();
}

#[test]
fn decodes_command_line_from_key_tree_in_l1() {
    let td = tempfile::tempdir().unwrap();
    let l1 = td.path();
    put_obj(
        l1,
        "cc01",
        b"-frontend\0-c\0/w/a.swift\0-module-name\0Core\0",
        &[],
    );
    put_obj(l1, "ee01", b"tree", &["cc01", "dd01"]);
    put_obj(l1, "dd01", b"6.4", &[]);
    put_obj(l1, "ff01", b"", &["ee01"]);
    let dec = KeyDecoder::L1(l1.to_path_buf());
    let cl = dec.command_line("llvmcas://ff01").unwrap();
    assert_eq!(
        cl,
        vec!["-frontend", "-c", "/w/a.swift", "-module-name", "Core"]
    );
    assert!(dec.command_line("ab12").is_none());
    assert!(KeyDecoder::None.command_line("ff01").is_none());
    assert!(read_l1_object(l1, "zz").is_none());
}

#[test]
fn explain_attributes_first_seen_then_path_input_and_eviction() {
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("cache");
    let l1 = base.join("cas-l1");
    let ledger = base.join("ledger.json");
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    for w in [&wt1, &wt2] {
        fs::create_dir_all(w.join("Core")).unwrap();
        fs::write(w.join("Core/A.swift"), b"let a = 1").unwrap();
    }
    let dd1 = base.join("dd1");
    let dd2 = base.join("dd2");
    let env = HashMap::new();
    let log_for = |wt: &Path, key: &str, hit: bool| {
        format!(
            "SwiftCompile normal arm64 Compiling\\ A.swift {}/Core/A.swift (in target 'Core' from project 'App')\nnote: Local cache {} for key: llvmcas://{key} (in target 'Core' from project 'App')\nCache {}\n\n",
            wt.display(),
            if hit { "hit" } else { "miss" },
            if hit { "hit" } else { "miss" }
        )
    };
    let run = |log: &str, wt: &Path, dd: &Path| {
        explain(&ExplainInputs {
            log,
            worktree: wt,
            derived_data: dd,
            cache_base: &base,
            decoder: &KeyDecoder::L1(l1.clone()),
            ledger_path: &ledger,
            build_env: &env,
            dropped_env: &[],
        })
    };
    // 1. cold (no prior ledger record): reported honestly as `unknown`, not guessed as `first_seen`
    let r = run(&log_for(&wt1, "aa01", false), &wt1, &dd1);
    assert_eq!(r["misses_by_reason"][REASON_UNKNOWN], 1);
    assert_eq!(r["unknown_share"], 1.0);
    assert!(r["misses_by_reason"].get(REASON_FIRST_SEEN).is_none());
    // 2. second worktree, key differs only by the worktree path in the command line
    put_obj(&l1, "aa01", b"", &["c101"]);
    put_obj(
        &l1,
        "c101",
        format!(
            "-frontend\0-c\0-file-compilation-dir\0{}\0-O\0",
            wt1.display()
        )
        .as_bytes(),
        &[],
    );
    put_obj(&l1, "aa02", b"", &["c102"]);
    put_obj(
        &l1,
        "c102",
        format!(
            "-frontend\0-c\0-file-compilation-dir\0{}\0-O\0",
            wt2.display()
        )
        .as_bytes(),
        &[],
    );
    let r = run(&log_for(&wt2, "aa02", false), &wt2, &dd2);
    assert_eq!(r["misses_by_reason"][REASON_ABSOLUTE_PATH], 1, "{r}");
    assert!(r["reasons"][0]["examples"][0]
        .as_str()
        .unwrap()
        .contains("worktree path in key"));
    assert_eq!(r["unknown_share"], 0.0);
    // 2b. same worktree, a flag changed
    put_obj(&l1, "aa05", b"", &["c105"]);
    put_obj(
        &l1,
        "c105",
        format!(
            "-frontend\0-c\0-file-compilation-dir\0{}\0-Onone\0",
            wt2.display()
        )
        .as_bytes(),
        &[],
    );
    let r = run(&log_for(&wt2, "aa05", false), &wt2, &dd2);
    assert_eq!(r["misses_by_reason"][REASON_SETTINGS_CHANGED], 1, "{r}");
    // 2c. same flags, same primary input, different key: an upstream input changed
    put_obj(&l1, "aa06", b"", &["c106", "f006"]);
    put_obj(
        &l1,
        "c106",
        format!(
            "-frontend\0-c\0-file-compilation-dir\0{}\0-Onone\0",
            wt2.display()
        )
        .as_bytes(),
        &[],
    );
    let r = run(&log_for(&wt2, "aa06", false), &wt2, &dd2);
    assert_eq!(r["misses_by_reason"][REASON_UPSTREAM_CHANGED], 1, "{r}");
    // 2d. undecodable keys are reported as unknown, never guessed
    let r = run(&log_for(&wt2, "aa07", false), &wt2, &dd2);
    assert_eq!(r["misses_by_reason"][REASON_UNKNOWN], 1, "{r}");
    assert_eq!(r["unknown_share"], 1.0);
    // 3. real edit: different input bytes (no key decoding needed)
    fs::write(wt2.join("Core/A.swift"), b"let a = 2").unwrap();
    let r = run(&log_for(&wt2, "aa03", false), &wt2, &dd2);
    assert_eq!(r["misses_by_reason"][REASON_INPUT_CHANGED], 1, "{r}");
    // 4. identical key but a miss: evicted
    let r = run(&log_for(&wt2, "aa03", false), &wt2, &dd2);
    assert_eq!(r["misses_by_reason"][REASON_EVICTED], 1, "{r}");
    // 5. hits are counted, not attributed
    let r = run(&log_for(&wt2, "aa03", true), &wt2, &dd2);
    assert_eq!(r["hits"], 1);
    assert!(r["unknown_share"].is_null());
    let human = format_human(&r);
    assert!(human.contains("1 hit / 0 miss"));
}

#[test]
fn explain_reports_uncacheable_time_scripts_and_env_drift() {
    let td = tempfile::tempdir().unwrap();
    let base = td.path();
    let ledger = base.join("l.json");
    let mut env = HashMap::new();
    env.insert("HOME".to_string(), "/h".to_string());
    let mk = |env: &HashMap<String, String>| {
        explain(&ExplainInputs {
            log: LOG,
            worktree: Path::new("/W"),
            derived_data: Path::new("/DD"),
            cache_base: base,
            decoder: &KeyDecoder::None,
            ledger_path: &ledger,
            build_env: env,
            dropped_env: &["TERM_SESSION_ID".to_string()],
        })
    };
    let r = mk(&env);
    assert_eq!(r["uncacheable_by_category"]["link"]["tasks"], 1);
    assert_eq!(r["uncacheable_by_category"]["scripts"]["seconds"], 0.1);
    assert!(r["uncacheable_by_category"].get("other").is_none(), "{r}");
    assert_eq!(r["script_phases_run"][0], "Stamp build info (App)");
    assert!(r["environment"]["drift"].is_null());
    env.insert("PATH".to_string(), "/x".to_string());
    let r = mk(&env);
    assert_eq!(r["environment"]["drift"]["added"][0], "PATH");
    assert!(format_human(&r).contains("environment changed"));
    assert!(format_human(&r).contains("1 session-specific"));
}

#[test]
fn parses_compile_c_with_indented_blank_lines_and_response_file() {
    // Real Xcode 27.1 CompileC block: lines 3 and 5 contain 4 spaces (`"    \n"`), NOT empty
    // lines. Using `concat!` preserves the exact leading spaces (unlike Rust `\` continuations).
    let log = concat!(
        "CompileC /tmp/wt/cache/derived-data/wt-a/Build/Intermediates.noindex/CoreBridge.o /tmp/wt/wt-a/CoreKit/CoreBridge.c normal arm64 c com.apple.compilers.llvm.clang.1_0.compiler (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "    cd /tmp/wt/wt-a\n",
        "    \n",
        "    Using response file: /tmp/wt/cache/derived-data/wt-a/Build/Intermediates.noindex/CoreBridge.resp\n",
        "    \n",
        "    /Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang -x c /tmp/wt/wt-a/CoreKit/CoreBridge.c\n",
        "note: cache miss: 0~oxZmuJEkvjRsFkCbsiQB2zyfsCEyrbxeoab-VgryOmOaf35MCO4uZ9W9RQZbEbuxWlfYgL38rJgeNeAWYySvLg== (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "Cache miss\n",
        "\n"
    );
    let p = parse_xcodebuild_log(log);
    assert_eq!(p.tasks.len(), 1);
    assert_eq!(p.tasks[0].kind, "CompileC");
    assert_eq!(p.tasks[0].cache_hit, Some(false));
    assert_eq!(
        p.tasks[0].key.as_deref(),
        Some("0~oxZmuJEkvjRsFkCbsiQB2zyfsCEyrbxeoab-VgryOmOaf35MCO4uZ9W9RQZbEbuxWlfYgL38rJgeNeAWYySvLg==")
    );
}

#[test]
fn cache_machinery_upload_blocks_never_double_count_interleaved_misses() {
    // Real Xcode 27.1 interleaved log:
    // 1. SwiftCompile already has `note: Local cache miss`, then `Cache miss` lands next to `SwiftCachingUpload`.
    // 2. SwiftExplicitDependencyGeneratePcm has no inline outcome, then its `Cache hit` lands inside
    //    a non-cacheable `WriteAuxiliaryFile` block AND a second `Cache hit` lands in `ClangCachingPruneData`.
    let log_interleaved = concat!(
        "SwiftExplicitDependencyGeneratePcm arm64 /DD/CoreKit-AAAAAAAAAAAAAAAAAAAAAAAAA.pcm\n",
        "\n",
        "WriteAuxiliaryFile /DD/CoreKit.LinkFileList (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "Cache hit\n",
        "\n",
        "SwiftCompile normal arm64 Compiling\\ CoreLogic.swift /W/CoreKit/CoreLogic.swift (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "note: Local cache miss for key: 0~qY_TvbYqjAXiEJPsDwaLiN3OWV0_8T3O8D-JaGOT1V1V40uIxYLfaZKyzcvb0GORX-csgheyAtKIt-vCkYhiJg== (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "\n",
        "SwiftCachingUpload 0~qY_TvbYqjAXiEJPsDwaLiN3OWV0_8T3O8D-JaGOT1V1V40uIxYLfaZKyzcvb0GORX-csgheyAtKIt-vCkYhiJg==\n",
        "note: uploaded CAS output object: 0~r4qHJEjYCxF56LOe9PNP4MkHv-g8aHl2bxN4DaJgIlnHMfalmuQodFKxfC3fM8gtsuBx7Qxs0_gE5CoNRVLa3A==\n",
        "Cache miss\n",
        "\n",
        "Cache hit\n",
        "ClangCachingPruneData /C/CompilationCache.noindex/plugin /Xcode/clang\n",
        "\n",
        "SwiftCompile normal arm64 Compiling\\ CoreHelper.swift /W/CoreKit/CoreHelper.swift (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "note: Local cache found for key: 0~UoDFr38yJZ4AGf1npo0RIEufrtQ0AsN0okPylSmZQ7FXH1D7jKfzBJIZC1rEy1q6wdhqrbuetTKJsecALjBm6g== (in target 'CoreKit' from project 'CacheWhyApp')\n",
        "Cache hit\n",
        "\n"
    );
    let p = parse_xcodebuild_log(log_interleaved);
    assert_eq!(p.hits(), 2, "PCM + CoreHelper = 2 hits; WriteAuxiliaryFile & ClangCachingPruneData must not absorb outcomes");
    assert_eq!(
        p.misses(),
        1,
        "SwiftCachingUpload must not double-count interleaved Cache miss"
    );
    assert!(p
        .tasks
        .iter()
        .filter(|t| t.is_cache_machinery() || t.kind == "WriteAuxiliaryFile")
        .all(|t| t.cache_hit.is_none()));
}

#[test]
fn pcm_hash_masking_avoids_false_settings_changed_on_single_pcm() {
    // Real Xcode 27.1 single SwiftExplicitDependencyGeneratePcm task whose -fmodule-file=...
    // context hashes rotate when an upstream header changes (no alt_keys involved: fails if
    // `.pcm` hash masking in `mask_cas_object_ids` is reverted!).
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("cache");
    let l1 = base.join("cas-l1");
    let ledger = base.join("ledger.json");
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    fs::create_dir_all(&wt1).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    let dd1 = base.join("dd1");
    let dd2 = base.join("dd2");

    put_obj(&l1, "aa10", b"", &["c110"]);
    put_obj(
        &l1,
        "c110",
        b"-cc1\0-fmodule-name=CoreKit\0-Xcc\0-fmodule-file=Foundation=Foundation-DMCZUSD1Z6SQ4QO7KE3TV26A9.pcm\0-Xcc\0-fmodule-file=_Builtin_stdbool=_Builtin_stdbool-18WHVZ5OPME7MYMM9M42SLCJY.pcm\0-emit-module\0",
        &[],
    );
    let log1 = format!(
        "SwiftExplicitDependencyGeneratePcm arm64 {}/CoreKit-AAAAAAAAAAAAAAAAAAAAAAAAA.pcm\nnote: Local cache miss for key: llvmcas://aa10\nCache miss\n\n",
        dd1.display()
    );
    let env = HashMap::new();
    let r1 = explain(&ExplainInputs {
        log: &log1,
        worktree: &wt1,
        derived_data: &dd1,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1.clone()),
        ledger_path: &ledger,
        build_env: &env,
        dropped_env: &[],
    });
    assert_eq!(r1["misses_by_reason"][REASON_UNKNOWN], 1);

    put_obj(&l1, "bb10", b"", &["c210"]);
    put_obj(
        &l1,
        "c210",
        b"-cc1\0-fmodule-name=CoreKit\0-Xcc\0-fmodule-file=Foundation=Foundation-9KLMNOPQRSTUVWXYZ12345678.pcm\0-Xcc\0-fmodule-file=_Builtin_stdbool=_Builtin_stdbool-87654321ZYXWVUTSRQPONMLK9.pcm\0-emit-module\0",
        &[],
    );
    let log2 = format!(
        "SwiftExplicitDependencyGeneratePcm arm64 {}/CoreKit-BBBBBBBBBBBBBBBBBBBBBBBBB.pcm\nnote: Local cache miss for key: llvmcas://bb10\nCache miss\n\n",
        dd2.display()
    );
    let r2 = explain(&ExplainInputs {
        log: &log2,
        worktree: &wt2,
        derived_data: &dd2,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1),
        ledger_path: &ledger,
        build_env: &env,
        dropped_env: &[],
    });
    assert_eq!(
        r2["misses_by_reason"][REASON_UPSTREAM_CHANGED], 1,
        "rotating PCM context hashes must attribute as upstream_changed, got {r2}"
    );
    assert!(
        r2["misses_by_reason"]
            .get(REASON_SETTINGS_CHANGED)
            .is_none(),
        "{r2}"
    );
}

#[test]
fn multi_variant_pcm_alt_keys_matches_closest_variant_avoiding_false_settings_changed() {
    // Real Xcode 27.1 mixed Swift+C framework emits TWO `CoreKit-*.pcm` tasks in one build
    // (C-only vs Swift-umbrella importing Foundation). Fails if `alt_keys` is reverted!
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("cache");
    let l1 = base.join("cas-l1");
    let ledger = base.join("ledger.json");
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    fs::create_dir_all(&wt1).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    let dd1 = base.join("dd1");
    let dd2 = base.join("dd2");

    // Build 1 emits [C-only, Swift-umbrella]; without `alt_keys`, Swift-umbrella overwrites C-only.
    put_obj(&l1, "aa01", b"", &["c101"]);
    put_obj(
        &l1,
        "c101",
        b"-cc1\0-fmodule-name=CoreKit\0-x\0objective-c\0-emit-module\0",
        &[],
    );
    put_obj(&l1, "aa02", b"", &["c102"]);
    put_obj(
        &l1,
        "c102",
        b"-cc1\0-fmodule-name=CoreKit\0-Xcc\0-fmodule-file=Foundation=Foundation-DMCZUSD1Z6SQ4QO7KE3TV26A9.pcm\0-emit-module\0",
        &[],
    );
    let log1 = format!(
        "SwiftExplicitDependencyGeneratePcm arm64 {}/CoreKit-AAAAAAAAAAAAAAAAAAAAAAAAA.pcm\nnote: Local cache miss for key: llvmcas://aa01\nCache miss\n\nSwiftExplicitDependencyGeneratePcm arm64 {}/CoreKit-BBBBBBBBBBBBBBBBBBBBBBBBB.pcm\nnote: Local cache miss for key: llvmcas://aa02\nCache miss\n\n",
        dd1.display(),
        dd1.display()
    );
    let mut env1 = HashMap::new();
    env1.insert("SDKROOT".into(), "/sdk".into());
    env1.insert("WT_PATH".into(), wt1.to_string_lossy().into_owned());
    let r1 = explain(&ExplainInputs {
        log: &log1,
        worktree: &wt1,
        derived_data: &dd1,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1.clone()),
        ledger_path: &ledger,
        build_env: &env1,
        dropped_env: &[],
    });
    assert_eq!(r1["misses_by_reason"][REASON_UNKNOWN], 2);
    assert_eq!(r1["unknown_share"], 1.0);

    // Build 2 in wt2: representative is C-only (`bb01`), which without `alt_keys` would
    // compare against `aa02` (Swift-umbrella) and falsely report `settings_changed`.
    put_obj(&l1, "bb01", b"", &["c201"]);
    put_obj(
        &l1,
        "c201",
        b"-cc1\0-fmodule-name=CoreKit\0-x\0objective-c\0-emit-module\0",
        &[],
    );
    put_obj(&l1, "bb02", b"", &["c202"]);
    put_obj(
        &l1,
        "c202",
        b"-cc1\0-fmodule-name=CoreKit\0-Xcc\0-fmodule-file=Foundation=Foundation-DMCZUSD1Z6SQ4QO7KE3TV26A9.pcm\0-emit-module\0",
        &[],
    );
    let log2 = format!(
        "SwiftExplicitDependencyGeneratePcm arm64 {}/CoreKit-CCCCCCCCCCCCCCCCCCCCCCCCC.pcm\nnote: Local cache miss for key: llvmcas://bb01\nCache miss\n\nSwiftExplicitDependencyGeneratePcm arm64 {}/CoreKit-DDDDDDDDDDDDDDDDDDDDDDDDD.pcm\nnote: Local cache miss for key: llvmcas://bb02\nCache miss\n\n",
        dd2.display(),
        dd2.display()
    );
    let mut env2 = HashMap::new();
    env2.insert("SDKROOT".into(), "/sdk".into());
    env2.insert("WT_PATH".into(), wt2.to_string_lossy().into_owned());
    env2.insert("MY_FLAG".into(), "1".into());
    let r2 = explain(&ExplainInputs {
        log: &log2,
        worktree: &wt2,
        derived_data: &dd2,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1),
        ledger_path: &ledger,
        build_env: &env2,
        dropped_env: &[],
    });
    assert_eq!(
        r2["misses_by_reason"][REASON_UPSTREAM_CHANGED], 2,
        "multi-variant PCM header edit must attribute as upstream_changed, got {r2}"
    );
    assert!(
        r2["misses_by_reason"]
            .get(REASON_SETTINGS_CHANGED)
            .is_none(),
        "{r2}"
    );
    // Cross-worktree env drift detects MY_FLAG without false-positive drift on WT_PATH.
    assert_eq!(r2["environment"]["drift"]["changed_since_last_build"], true);
    assert_eq!(r2["environment"]["drift"]["added"], json!(["MY_FLAG"]));
    assert_eq!(r2["environment"]["drift"]["changed"], json!([]));
}

#[test]
fn missing_ledger_after_source_edit_reports_unknown_not_first_seen() {
    let td = tempfile::tempdir().unwrap();
    let base = td.path().join("cache");
    let l1 = base.join("cas-l1");
    let ledger = base.join("ledger.json");
    let wt = td.path().join("wt");
    fs::create_dir_all(wt.join("Core")).unwrap();
    fs::write(wt.join("Core/A.swift"), b"let a = 1\n").unwrap();
    let dd = base.join("dd");
    let env = HashMap::new();
    let log_for = |key: &str| {
        format!(
            "SwiftCompile normal arm64 Compiling\\ A.swift {}/Core/A.swift (in target 'Core' from project 'App')\nnote: Local cache miss for key: llvmcas://{key} (in target 'Core' from project 'App')\nCache miss\n\n",
            wt.display()
        )
    };
    let _ = explain(&ExplainInputs {
        log: &log_for("aa01"),
        worktree: &wt,
        derived_data: &dd,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1.clone()),
        ledger_path: &ledger,
        build_env: &env,
        dropped_env: &[],
    });
    // Delete ledger, then edit Swift source: must NOT claim `first_seen` with unknown_share=0.0!
    fs::remove_file(&ledger).unwrap();
    fs::write(wt.join("Core/A.swift"), b"let a = 2\n").unwrap();
    let r = explain(&ExplainInputs {
        log: &log_for("aa02"),
        worktree: &wt,
        derived_data: &dd,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1),
        ledger_path: &ledger,
        build_env: &env,
        dropped_env: &[],
    });
    assert_eq!(r["misses_by_reason"][REASON_UNKNOWN], 1, "{r}");
    assert_eq!(r["unknown_share"], 1.0, "{r}");
    assert!(
        r["misses_by_reason"].get(REASON_FIRST_SEEN).is_none(),
        "{r}"
    );
    assert!(
        r["reasons"][0]["examples"][0]
            .as_str()
            .unwrap()
            .contains("no prior ledger record"),
        "{r}"
    );
}

#[test]
fn run_cache_why_handles_target_filter_failed_build_empty_log_and_prior_ledger_log_mode() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let wt = td.path().join("wt");
    fs::create_dir_all(wt.join("Core")).unwrap();
    fs::write(wt.join("Core/A.swift"), b"let a = 1\n").unwrap();

    // 1. Missing record fails explicitly (never fabricates).
    let err = run_cache_why(&wt, None, None, Some(&cache)).unwrap_err();
    assert!(err.downcast_ref::<CacheWhyUnavailable>().is_some());
    assert!(err
        .to_string()
        .contains("no local build cache-why record found"));

    // 2. Empty log and non-cache log return CacheWhyUnavailable (never ok: true / 0/0).
    let empty_log = td.path().join("empty.log");
    fs::write(&empty_log, "").unwrap();
    let err_empty = run_cache_why(&wt, None, Some(&empty_log), Some(&cache)).unwrap_err();
    assert!(err_empty.downcast_ref::<CacheWhyUnavailable>().is_some());
    assert!(err_empty
        .to_string()
        .contains("no Xcode compilation cache lines"));

    let no_cache_log = td.path().join("no-cache.log");
    fs::write(&no_cache_log, "** BUILD SUCCEEDED **\n").unwrap();
    let err_nocache = run_cache_why(&wt, None, Some(&no_cache_log), Some(&cache)).unwrap_err();
    assert!(err_nocache.downcast_ref::<CacheWhyUnavailable>().is_some());

    // 3. Failed last local build prints `last local build failed; see <log>` (not `run build --local first`).
    let rec_path = cache_why_record_path(&cache, &wt).unwrap();
    let work_dir = rec_path.parent().unwrap();
    write_cache_why_record(
        work_dir,
        &json!({
            "status": "failed",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "xcodebuild_log": "/tmp/failed-xcodebuild.log",
            "cache_setup": {},
            "cache_report": Value::Null,
        }),
    )
    .unwrap();
    let err_failed = run_cache_why(&wt, None, None, Some(&cache)).unwrap_err();
    assert!(err_failed.downcast_ref::<CacheWhyUnavailable>().is_some());
    assert!(
        err_failed
            .to_string()
            .contains("last local build failed; see /tmp/failed-xcodebuild.log"),
        "unexpected failed-build message: {err_failed}"
    );

    // 4. Matching `--log` uses pre-build ledger snapshot (NOT post-build ledger!) and reports
    // `environment.status = unavailable` when build_env_digest is absent (never fake `removed`).
    let dd = cache.join("dd");
    let ledger = cache.join("ledger.json");
    let mut build_env = HashMap::new();
    build_env.insert("HOME".into(), "/h".into());
    build_env.insert("SDKROOT".into(), "/sdk".into());
    let log1 = format!(
        "SwiftCompile normal arm64 Compiling\\ A.swift {}/Core/A.swift (in target 'Core' from project 'App')\nnote: Local cache miss for key: llvmcas://aa01 (in target 'Core' from project 'App')\nCache miss\n\n",
        wt.display()
    );
    let _ = explain(&ExplainInputs {
        log: &log1,
        worktree: &wt,
        derived_data: &dd,
        cache_base: &cache,
        decoder: &KeyDecoder::None,
        ledger_path: &ledger,
        build_env: &build_env,
        dropped_env: &[],
    });
    // Snapshot pre-build ledger BEFORE build 2 mutates it.
    let prior_snap = snapshot_prior_ledger(&ledger, work_dir).unwrap();
    fs::write(wt.join("Core/A.swift"), b"let a = 2\n").unwrap();
    let log2 = format!(
        "SwiftCompile normal arm64 Compiling\\ A.swift {}/Core/A.swift (in target 'Core' from project 'App')\nnote: Local cache miss for key: llvmcas://aa02 (in target 'Core' from project 'App')\nCache miss\n\n",
        wt.display()
    );
    let rep2 = explain(&ExplainInputs {
        log: &log2,
        worktree: &wt,
        derived_data: &dd,
        cache_base: &cache,
        decoder: &KeyDecoder::None,
        ledger_path: &ledger,
        build_env: &build_env,
        dropped_env: &[],
    });
    assert_eq!(rep2["misses_by_reason"][REASON_INPUT_CHANGED], 1);

    let copied_log2 = td.path().join("copied-log2.log");
    fs::write(&copied_log2, &log2).unwrap();
    // Record without `build_env_digest` to verify env drift reports `unavailable` instead of fake `removed`.
    write_cache_why_record(
        work_dir,
        &json!({
            "status": "ok",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "derived_data": dd,
            "xcodebuild_log": copied_log2,
            "xcodebuild_log_sha256": sha256_hex(log2.as_bytes()),
            "prior_ledger_path": prior_snap,
            "cache_setup": {},
            "cache_report": rep2,
        }),
    )
    .unwrap();

    let via_log = run_cache_why(&wt, None, Some(&copied_log2), Some(&cache)).unwrap();
    assert_eq!(via_log["source"], "log_read_only");
    assert_eq!(
        via_log["cache_report"]["misses_by_reason"][REASON_INPUT_CHANGED], 1,
        "--log must compare against pre-build ledger snapshot, not post-build ledger: {via_log}"
    );
    assert!(
        via_log["cache_report"]["misses_by_reason"]
            .get(REASON_EVICTED)
            .is_none(),
        "{via_log}"
    );
    assert_eq!(
        via_log["cache_report"]["environment"]["status"],
        "unavailable"
    );
    assert!(via_log["cache_report"]["environment"]["drift"].is_null());

    // Unrelated log (hash mismatch) returns CacheWhyUnavailable.
    let unrelated_log = td.path().join("unrelated.log");
    fs::write(&unrelated_log, &log1).unwrap();
    let err_unrel = run_cache_why(&wt, None, Some(&unrelated_log), Some(&cache)).unwrap_err();
    assert!(err_unrel.downcast_ref::<CacheWhyUnavailable>().is_some());

    // 5. Target filtering on saved report.
    let rep_multi = explain_read_only(&ExplainInputs {
        log: LOG,
        worktree: &wt,
        derived_data: &cache.join("dd"),
        cache_base: &cache,
        decoder: &KeyDecoder::None,
        ledger_path: &cache.join("other-ledger.json"),
        build_env: &HashMap::new(),
        dropped_env: &[],
    });
    write_cache_why_record(
        work_dir,
        &json!({
            "status": "ok",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "cache_setup": {},
            "xcodebuild_log": "/tmp/fake.log",
            "cache_report": rep_multi,
        }),
    )
    .unwrap();

    let full = run_cache_why(&wt, None, None, Some(&cache)).unwrap();
    assert_eq!(full["ok"], true);
    assert_eq!(full["cache_report"]["hits"], 2);
    assert_eq!(full["cache_report"]["misses"], 2);

    let core = run_cache_why(&wt, Some("Core"), None, Some(&cache)).unwrap();
    assert_eq!(core["target"], "Core");
    assert_eq!(core["cache_report"]["hits"], 1);
    assert_eq!(core["cache_report"]["misses"], 1);

    let missing_tg = run_cache_why(&wt, Some("NoSuchTarget"), None, Some(&cache)).unwrap_err();
    assert!(missing_tg.to_string().contains("NoSuchTarget"));
}

#[test]
fn cache_why_and_format_human_surface_priors_fix_skipped_notices() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let wt = td.path().join("wt");
    fs::create_dir_all(wt.join("Core")).unwrap();
    fs::write(wt.join("Core/A.swift"), b"let a = 1\n").unwrap();

    let rec_path = cache_why_record_path(&cache, &wt).unwrap();
    let work_dir = rec_path.parent().unwrap();
    let ledger = cache.join("ledger.json");
    let prior_snap = snapshot_prior_ledger(&ledger, work_dir).unwrap();
    let mut rep = explain_read_only(&ExplainInputs {
        log: LOG,
        worktree: &wt,
        derived_data: &cache.join("dd"),
        cache_base: &cache,
        decoder: &KeyDecoder::None,
        ledger_path: &ledger,
        build_env: &HashMap::new(),
        dropped_env: &[],
    });
    let pf = json!({
        "enabled": true,
        "active": true,
        "supported_versions": ["1.6"],
        "files_scanned": 2,
        "files_patched": 0,
        "inputs_marked": 0,
        "skipped_unsupported_version": 1,
        "skipped_other": 1,
        "skipped": [
            {
                "path": "/dd/FutureMod-primary.priors",
                "reason": "priors fix skipped: format version 1.7 unverified"
            },
            {
                "path": "/dd/CorruptMod-primary.priors",
                "reason": "priors fix skipped: failed to parse priors file (the file does not start with the magic DDEP)"
            }
        ],
        "notices": [
            "priors fix skipped: format version 1.7 unverified (FutureMod-primary.priors)",
            "priors fix skipped: failed to parse priors file (the file does not start with the magic DDEP) (CorruptMod-primary.priors)"
        ],
        "seconds": 0.002
    });
    rep.as_object_mut()
        .unwrap()
        .insert("priors_fix".into(), pf.clone());

    let log_file = td.path().join("build.log");
    fs::write(&log_file, LOG).unwrap();
    write_cache_why_record(
        work_dir,
        &json!({
            "status": "ok",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "derived_data": cache.join("dd"),
            "xcodebuild_log": log_file,
            "xcodebuild_log_sha256": sha256_hex(LOG.as_bytes()),
            "prior_ledger_path": prior_snap,
            "cache_setup": { "priors_fix": pf },
            "cache_report": rep,
        }),
    )
    .unwrap();

    for why in [
        run_cache_why(&wt, None, None, Some(&cache)).unwrap(),
        run_cache_why(&wt, Some("Core"), None, Some(&cache)).unwrap(),
        run_cache_why(&wt, None, Some(&log_file), Some(&cache)).unwrap(),
    ] {
        let human = format_human(&why["cache_report"]);
        assert!(
            human.contains("priors fix skipped: format version 1.7 unverified"),
            "missing unverified version notice in human output:\n{human}"
        );
        assert!(
            human.contains("priors fix skipped: failed to parse priors file ("),
            "missing parse failure notice in human output:\n{human}"
        );
        assert_eq!(
            why["cache_report"]["priors_fix"]["skipped_unsupported_version"],
            1
        );
    }

    // Legacy record with `skipped` only (no `notices`) and `skipped_reason` still render cleanly.
    let legacy = json!({
        "hits": 1,
        "misses": 0,
        "tasks_executed": 1,
        "priors_fix": {
            "enabled": true,
            "active": false,
            "skipped_reason": "untrusted_pr",
            "skipped": [
                { "path": "/dd/M.priors", "reason": "priors fix skipped: format version 2.0 unverified" }
            ]
        }
    });
    let legacy_human = format_human(&legacy);
    assert!(legacy_human.contains("priors fix skipped: format version 2.0 unverified"));
    assert!(legacy_human.contains("priors fix skipped: untrusted_pr"));
}

#[test]
fn unchanged_same_module_siblings_are_attributed_to_same_module_changed_not_input_changed() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let dd = td.path().join("dd");
    let base = td.path().join("cache");
    let l1 = base.join("cas-l1");
    let ledger = base.join("ledger.json");
    fs::create_dir_all(wt.join("App")).unwrap();
    fs::write(wt.join("App/OrderRow.swift"), b"let x = 1\n").unwrap();
    fs::write(wt.join("App/App.swift"), b"let app = 1\n").unwrap();
    fs::write(wt.join("App/OrdersView.swift"), b"let view = 1\n").unwrap();

    let cmd = format!(
        "-frontend\0-c\0-file-compilation-dir\0{}\0-Onone\0",
        wt.display()
    );
    for (k, c) in [
        ("1101", "c101"),
        ("1102", "c102"),
        ("1103", "c103"),
        ("2201", "c201"),
        ("2202", "c202"),
        ("2203", "c203"),
    ] {
        put_obj(&l1, k, b"", &[c]);
        put_obj(&l1, c, cmd.as_bytes(), &[]);
    }

    let make_log = |k1: &str, k2: &str, k3: &str| {
        format!(
            "SwiftCompile normal arm64 Compiling\\ OrderRow.swift {wt}/App/OrderRow.swift (in target 'Food Truck' from project 'Food Truck')\n\
             note: Local cache miss for key: llvmcas://{k1} (in target 'Food Truck' from project 'Food Truck')\n\
             Cache miss\n\n\
             SwiftCompile normal arm64 Compiling\\ App.swift {wt}/App/App.swift (in target 'Food Truck' from project 'Food Truck')\n\
             note: Local cache miss for key: llvmcas://{k2} (in target 'Food Truck' from project 'Food Truck')\n\
             Cache miss\n\n\
             SwiftCompile normal arm64 Compiling\\ OrdersView.swift {wt}/App/OrdersView.swift (in target 'Food Truck' from project 'Food Truck')\n\
             note: Local cache miss for key: llvmcas://{k3} (in target 'Food Truck' from project 'Food Truck')\n\
             Cache miss\n\n",
            wt = wt.display()
        )
    };
    let env = HashMap::new();
    let _ = explain(&ExplainInputs {
        log: &make_log("1101", "1102", "1103"),
        worktree: &wt,
        derived_data: &dd,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1.clone()),
        ledger_path: &ledger,
        build_env: &env,
        dropped_env: &[],
    });

    fs::write(wt.join("App/OrderRow.swift"), b"let x = 2\n").unwrap();
    let rep = explain(&ExplainInputs {
        log: &make_log("2201", "2202", "2203"),
        worktree: &wt,
        derived_data: &dd,
        cache_base: &base,
        decoder: &KeyDecoder::L1(l1.clone()),
        ledger_path: &ledger,
        build_env: &env,
        dropped_env: &[],
    });

    assert_eq!(rep["misses"], 3, "{rep}");
    assert_eq!(
        rep["misses_by_reason"][REASON_INPUT_CHANGED], 1,
        "only the genuinely edited file may be attributed to input_changed: {rep}"
    );
    assert_eq!(
        rep["misses_by_reason"][REASON_SAME_MODULE_CHANGED], 2,
        "unchanged sibling files must be attributed to same_module_changed: {rep}"
    );
    assert_eq!(rep["unknown_share"], 0.0, "{rep}");
}

#[test]
fn tree_v1_named_ref_extracts_command_line_entry_and_rejects_malformed() {
    // Exact 33-byte `llvm::cas::schema::tree::v1` layout captured from Xcode 27.1 Swift keys:
    // offsets=[14, 26, 33], kinds=[0, 0], names="command-line" + "version"
    let data = b"\x0e\x00\x00\x00\x1a\x00\x00\x00\x21\x00\x00\x00\x00\x00command-lineversion";
    let refs = vec![
        "0~schema".to_string(),
        "0~cmdline".to_string(),
        "0~version".to_string(),
    ];
    assert_eq!(
        tree_v1_named_ref(data, &refs, "command-line"),
        Some("0~cmdline")
    );
    assert_eq!(tree_v1_named_ref(data, &refs, "version"), Some("0~version"));
    assert_eq!(tree_v1_named_ref(data, &refs, "missing"), None);

    // Wrong ref count, truncated payload, or wrong offset[0] must return None (safe BFS fallback).
    assert_eq!(tree_v1_named_ref(data, &refs[..2], "command-line"), None);
    assert_eq!(tree_v1_named_ref(&data[..10], &refs, "command-line"), None);
    let mut bad = data.to_vec();
    bad[0] = 0x0f;
    assert_eq!(tree_v1_named_ref(&bad, &refs, "command-line"), None);
}

#[test]
fn fast_git_common_dir_matches_git_for_repo_and_linked_worktree() {
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let main_wt = td.path().join("main");
    let linked_wt = td.path().join("linked");
    let sub = main_wt.join("Sub");
    fs::create_dir_all(&sub).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&main_wt, &["init", "-q", "-b", "main"]);
    fs::write(sub.join("a.swift"), "let a = 1\n").unwrap();
    run_git(&main_wt, &["add", "-A"]);
    run_git(
        &main_wt,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    run_git(
        &main_wt,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked_wt.to_str().unwrap(),
            "HEAD",
        ],
    );

    let git_main = fs::canonicalize(run_git(
        &main_wt,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    ))
    .unwrap();
    let fast_main =
        fs::canonicalize(fast_git_common_dir(&main_wt).expect("main .git dir")).unwrap();
    let fast_linked =
        fs::canonicalize(fast_git_common_dir(&linked_wt).expect("linked .git file")).unwrap();
    assert_eq!(fast_main, git_main);
    assert_eq!(fast_linked, git_main);
    assert_eq!(repo_family_id(&main_wt), repo_family_id(&linked_wt));

    // Subdirectory has no `.git` directly -> fast path returns None, repo_family_id falls back to git.
    assert!(fast_git_common_dir(&sub).is_none());
    assert_eq!(repo_family_id(&sub), repo_family_id(&main_wt));
}

#[test]
fn snapshot_prior_ledger_preserves_valid_json_and_handles_missing_or_corrupt() {
    let td = tempfile::tempdir().unwrap();
    let ledger = td.path().join("ledger.json");
    let work = td.path().join("work");

    // Missing ledger -> valid empty ledger snapshot.
    let snap1 = snapshot_prior_ledger(&ledger, &work).unwrap();
    let parsed1: Ledger = serde_json::from_slice(&fs::read(&snap1).unwrap()).unwrap();
    assert!(parsed1.tasks.is_empty());

    // Valid ledger -> preserved byte-for-byte.
    let mut l = Ledger::default();
    l.tasks.insert(
        "t1".into(),
        LedgerEntry {
            key: "k1".into(),
            ..Default::default()
        },
    );
    let raw = serde_json::to_vec(&l).unwrap();
    fs::write(&ledger, &raw).unwrap();
    let snap2 = snapshot_prior_ledger(&ledger, &work).unwrap();
    assert_eq!(fs::read(&snap2).unwrap(), raw);

    // Corrupt ledger -> falls back to empty valid ledger.
    fs::write(&ledger, b"{not valid json").unwrap();
    let snap3 = snapshot_prior_ledger(&ledger, &work).unwrap();
    let parsed3: Ledger = serde_json::from_slice(&fs::read(&snap3).unwrap()).unwrap();
    assert!(parsed3.tasks.is_empty());
}

#[test]
fn direct_cache_report_wording_distinguishes_cached_and_compiled() {
    let warm = json!({
        "engine": "direct",
        "hits": 9,
        "misses": 0,
        "cacheable_tasks": 9,
        "tasks_total": 9,
        "tasks_cached": 9,
        "tasks_executed": 0,
        "reasons": []
    });
    let warm_txt = format_human(&warm);
    assert!(
        warm_txt.contains("cache: 9 hit / 0 miss of 9 tasks (0 compiled, 9 cached)"),
        "{warm_txt}"
    );
    assert!(!warm_txt.contains("9 tasks executed"), "{warm_txt}");

    let partial = json!({
        "engine": "direct",
        "hits": 7,
        "misses": 2,
        "cacheable_tasks": 9,
        "tasks_total": 9,
        "tasks_cached": 7,
        "tasks_executed": 2,
        "reasons": []
    });
    let partial_txt = format_human(&partial);
    assert!(
        partial_txt.contains("cache: 7 hit / 2 miss of 9 tasks (2 compiled, 7 cached)"),
        "{partial_txt}"
    );

    // Legacy saved Direct report without `tasks_total` still renders compiled=misses cleanly.
    let legacy_direct = json!({
        "engine": "direct",
        "hits": 9,
        "misses": 0,
        "cacheable_tasks": 9,
        "tasks_executed": 9,
        "reasons": []
    });
    let legacy_txt = format_human(&legacy_direct);
    assert!(
        legacy_txt.contains("cache: 9 hit / 0 miss of 9 tasks (0 compiled, 9 cached)"),
        "{legacy_txt}"
    );
}

#[test]
fn cache_why_after_failed_direct_build_never_points_to_older_xcodebuild_log() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let cache = td.path().join("cache");
    fs::create_dir_all(&wt).unwrap();

    let rec_path = cache_why_record_path(&cache, &wt).unwrap();
    let work_dir = rec_path.parent().unwrap();
    fs::create_dir_all(work_dir).unwrap();

    // 1. Earlier successful xcodebuild run leaves both `xcodebuild.log` and an ok record.
    let stale_xc_log = work_dir.join("xcodebuild.log");
    fs::write(&stale_xc_log, "** BUILD SUCCEEDED **\n").unwrap();
    write_cache_why_record(
        work_dir,
        &json!({
            "status": "ok",
            "engine": "xcodebuild",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "xcodebuild_log": stale_xc_log,
            "cache_setup": {},
            "cache_report": {
                "hits": 4,
                "misses": 0,
                "cacheable_tasks": 4,
                "tasks_executed": 4,
            },
        }),
    )
    .unwrap();

    // 2. Subsequent Direct Engine build fails and overwrites `cache-why.json` without
    //    touching the older `xcodebuild.log`. Generic header precedes the compiler `error:`
    //    line so we also verify `cache-why` surfaces the real error line.
    write_cache_why_record(
        work_dir,
        &json!({
            "status": "failed",
            "engine": "direct",
            "scheme": "Halves",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "cache_base": cache,
            "error": "Direct Engine compile failed for target 'Halves'\nSources/Main.swift:12:5: error: cannot find 'missingSymbol' in scope\nstack detail",
            "recorded_at_unix": 1_800_000_000i64,
        }),
    )
    .unwrap();

    let err = run_cache_why(&wt, None, None, Some(&cache))
        .expect_err("failed direct build must return CacheWhyUnavailable");
    let unavail = err
        .downcast_ref::<CacheWhyUnavailable>()
        .expect("must downcast to CacheWhyUnavailable");
    assert!(
        unavail.xcodebuild_log.is_none(),
        "failed direct build must NEVER attach stale xcodebuild.log, got {:?}",
        unavail.xcodebuild_log
    );
    assert!(
        !unavail.reason.contains("xcodebuild.log"),
        "reason must not point to older xcodebuild.log: {}",
        unavail.reason
    );
    assert!(
        unavail.reason.contains("last local direct build failed")
            && unavail
                .reason
                .contains("cannot find 'missingSymbol' in scope"),
        "reason should report the failed direct build concisely: {}",
        unavail.reason
    );
}

fn sample_direct_breakdown(
    action_id: &str,
    target: &str,
    kind: xcloom_direct::direct_macos::ActionKind,
    outcome: xcloom_direct::direct_macos::ActionCacheOutcome,
) -> xcloom_direct::direct_macos::ActionKeyBreakdown {
    use std::collections::BTreeMap;
    let mut source_inputs = BTreeMap::new();
    source_inputs.insert("Sources/App.swift".to_string(), "1111aaaa".to_string());
    let mut upstream_abi = BTreeMap::new();
    upstream_abi.insert(
        "dep_swiftmodule:CoreKit".to_string(),
        "2222bbbb".to_string(),
    );
    let mut b = xcloom_direct::direct_macos::ActionKeyBreakdown {
        action_id: action_id.to_string(),
        target_name: target.to_string(),
        kind,
        tool_ver: "platform=ios-simulator;sdk=18.2;swift=6.2;clang=17.0;tc=abcd".to_string(),
        normalized_argv: vec![
            "-target".into(),
            "arm64-apple-ios17.0-simulator".into(),
            "-Onone".into(),
        ],
        env: BTreeMap::new(),
        source_inputs,
        upstream_abi,
        pcm_hash: None,
        digest: String::new(),
        outcome,
    };
    b.digest = b.compute_structured_digest();
    b
}

#[test]
fn direct_action_breakdown_attributes_every_changed_field_accurately() {
    use std::collections::BTreeMap;
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let base = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftFrontendEmitModule,
        ActionCacheOutcome::Miss,
    );

    // 1. First seen (no prior entry)
    let d_first = diff_single_direct_action(None, &base);
    assert_eq!(d_first.primary_reason, REASON_FIRST_SEEN);
    assert_eq!(d_first.changed_fields, vec![DirectMissField::FirstSeen]);

    // 2. Same digest yet missed -> Evicted
    let d_evicted = diff_single_direct_action(Some(&base), &base);
    assert_eq!(d_evicted.primary_reason, REASON_EVICTED);
    assert_eq!(d_evicted.changed_fields, vec![DirectMissField::Evicted]);

    // 3. tool_ver changed
    let mut b_tool = base.clone();
    b_tool.tool_ver = "platform=ios-simulator;sdk=18.4;swift=6.3;clang=17.0;tc=ef01".to_string();
    b_tool.digest = b_tool.compute_structured_digest();
    let d_tool = diff_single_direct_action(Some(&base), &b_tool);
    assert_eq!(d_tool.primary_reason, REASON_TOOL_VER_CHANGED);
    assert_eq!(d_tool.changed_fields, vec![DirectMissField::ToolVer]);
    assert!(d_tool.field_details["tool_ver"].contains("18.4"));

    // 4. normalized_argv changed
    let mut b_argv = base.clone();
    b_argv.normalized_argv.push("-DEXTRA_FLAG".into());
    b_argv.digest = b_argv.compute_structured_digest();
    let d_argv = diff_single_direct_action(Some(&base), &b_argv);
    assert_eq!(d_argv.primary_reason, REASON_NORMALIZED_ARGV_CHANGED);
    assert_eq!(d_argv.changed_fields, vec![DirectMissField::NormalizedArgv]);
    assert!(d_argv.field_details["normalized_argv"].contains("+-DEXTRA_FLAG"));

    // 5. env changed
    let mut b_env = base.clone();
    b_env.env.insert("SWIFT_EXEC".into(), "custom".into());
    b_env.digest = b_env.compute_structured_digest();
    let d_env = diff_single_direct_action(Some(&base), &b_env);
    assert_eq!(d_env.primary_reason, REASON_ENV_CHANGED);
    assert_eq!(d_env.changed_fields, vec![DirectMissField::Env]);
    assert!(d_env.field_details["env"].contains("+SWIFT_EXEC"));

    // 6. source_inputs changed
    let mut b_src = base.clone();
    b_src
        .source_inputs
        .insert("Sources/App.swift".into(), "9999ffff".into());
    b_src.digest = b_src.compute_structured_digest();
    let d_src = diff_single_direct_action(Some(&base), &b_src);
    assert_eq!(d_src.primary_reason, REASON_SOURCE_INPUTS_CHANGED);
    assert_eq!(d_src.changed_fields, vec![DirectMissField::SourceInputs]);
    assert!(d_src.field_details["source_inputs"].contains("~Sources/App.swift"));

    // 7. upstream_abi changed
    let mut b_abi = base.clone();
    b_abi
        .upstream_abi
        .insert("dep_swiftmodule:CoreKit".into(), "7777cccc".into());
    b_abi.digest = b_abi.compute_structured_digest();
    let d_abi = diff_single_direct_action(Some(&base), &b_abi);
    assert_eq!(d_abi.primary_reason, REASON_UPSTREAM_ABI_CHANGED);
    assert_eq!(d_abi.changed_fields, vec![DirectMissField::UpstreamAbi]);
    assert!(d_abi.field_details["upstream_abi"].contains("~dep_swiftmodule:CoreKit"));

    // 8. pcm_hash changed
    let mut b_pcm = base.clone();
    b_pcm.pcm_hash = Some("deadbeef00112233".into());
    b_pcm.digest = b_pcm.compute_structured_digest();
    let d_pcm = diff_single_direct_action(Some(&base), &b_pcm);
    assert_eq!(d_pcm.primary_reason, REASON_PCM_HASH_CHANGED);
    assert_eq!(d_pcm.changed_fields, vec![DirectMissField::PcmHash]);
    assert!(d_pcm.field_details["pcm_hash"].contains("none -> deadbeef0011"));

    // 9. Multi-field change reports all changed fields and deterministic primary cause
    let mut b_multi = base.clone();
    b_multi.normalized_argv.push("-O".into());
    b_multi
        .source_inputs
        .insert("Sources/App.swift".into(), "00001111".into());
    b_multi.digest = b_multi.compute_structured_digest();
    let d_multi = diff_single_direct_action(Some(&base), &b_multi);
    assert_eq!(d_multi.primary_reason, REASON_NORMALIZED_ARGV_CHANGED);
    assert_eq!(
        d_multi.changed_fields,
        vec![
            DirectMissField::NormalizedArgv,
            DirectMissField::SourceInputs
        ]
    );

    // 10. Aggregation across targets produces zero unknown_share when all causes are proved
    let mut prior = BTreeMap::new();
    prior.insert(base.action_id.clone(), base);
    let attr = build_direct_breakdown_attribution(
        &prior,
        &[b_src, b_abi.with_outcome(ActionCacheOutcome::Hit)],
        1,
    );
    assert_eq!(attr.unknown_share, 0.0);
    assert_eq!(attr.keys_compared, 2);
    assert_eq!(attr.reasons[0]["reason"], REASON_SOURCE_INPUTS_CHANGED);
    assert_eq!(attr.reasons[0]["count"], 1);
    assert_eq!(attr.top_causes[0]["reason"], REASON_SOURCE_INPUTS_CHANGED);
    assert_eq!(attr.top_causes[0]["tasks"], 1);
}

#[test]
fn direct_cache_why_persists_ledger_and_supports_target_filtering_across_builds() {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&wt).unwrap();

    let swift_b1 = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftFrontendEmitModule,
        ActionCacheOutcome::Miss,
    );
    let clang_b1 = sample_direct_breakdown(
        "clang:CoreKit:Core.m",
        "CoreKit",
        ActionKind::ClangCompile,
        ActionCacheOutcome::Miss,
    );

    // Build 1 (cold): both actions attributed to `first_seen`.
    let mut rep1 = json!({ "engine": "direct", "hits": 0, "misses": 2, "cacheable_tasks": 2 });
    let mut exp1 = json!({ "hits": 0, "misses": 2, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain(
        &cache,
        &wt,
        &[swift_b1.clone(), clang_b1.clone()],
        2,
        &mut rep1,
        Some(&mut exp1),
    );
    assert_eq!(rep1["reasons"][0]["reason"], REASON_FIRST_SEEN);
    assert_eq!(rep1["reasons"][0]["count"], 2);
    assert_eq!(exp1["top_causes"][0]["reason"], REASON_FIRST_SEEN);

    // Build 2 (edit App.swift, CoreKit hits CAS): `App` reports `source_inputs_changed`,
    // `CoreKit` reports 1 hit / 0 misses, and `run_cache_why --target App` filters cleanly.
    let mut swift_b2 = swift_b1;
    swift_b2
        .source_inputs
        .insert("Sources/App.swift".into(), "abcdef999999".into());
    swift_b2.digest = swift_b2.compute_structured_digest();
    let clang_b2 = clang_b1.with_outcome(ActionCacheOutcome::Hit);

    let mut rep2 = json!({ "engine": "direct", "hits": 1, "misses": 1, "cacheable_tasks": 2 });
    let mut exp2 = json!({ "hits": 1, "misses": 1, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain(
        &cache,
        &wt,
        &[swift_b2, clang_b2],
        1,
        &mut rep2,
        Some(&mut exp2),
    );
    assert_eq!(rep2["reasons"][0]["reason"], REASON_SOURCE_INPUTS_CHANGED);
    assert_eq!(rep2["reasons"][0]["count"], 1);
    assert_eq!(rep2["unknown_share"], 0.0);
    assert_eq!(
        exp2["top_causes"][0]["reason"],
        REASON_SOURCE_INPUTS_CHANGED
    );

    let cw_path = cache_why_record_path(&cache, &wt).unwrap();
    write_cache_why_record(
        cw_path.parent().unwrap(),
        &json!({
            "status": "ok",
            "engine": "direct",
            "scheme": "App",
            "worktree": fs::canonicalize(&wt).unwrap(),
            "cache_base": cache,
            "recorded_at_unix": 1_800_000_010i64,
            "cache_setup": { "engine": "direct" },
            "cache_report": rep2,
        }),
    )
    .unwrap();

    let why_app = run_cache_why(&wt, Some("App"), None, Some(&cache)).unwrap();
    assert_eq!(why_app["target"], "App");
    assert_eq!(why_app["cache_report"]["target"], "App");
    assert_eq!(why_app["cache_report"]["misses"], 1);
    assert_eq!(
        why_app["cache_report"]["reasons"][0]["reason"],
        REASON_SOURCE_INPUTS_CHANGED
    );
    let human = format_human(&why_app["cache_report"]);
    assert!(
        human.contains(REASON_SOURCE_INPUTS_CHANGED),
        "human output must show field-level reason:\n{human}"
    );
}

#[test]
fn direct_receipt_hit_with_empty_breakdowns_emits_no_bogus_evicted_reasons() {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&wt).unwrap();

    // Build 1: cold miss populates the ledger.
    let swift_b1 = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftCompileDriver,
        ActionCacheOutcome::Miss,
    );
    let mut rep1 = json!({ "engine": "direct", "hits": 0, "misses": 1, "cacheable_tasks": 1 });
    enrich_direct_cache_report_and_explain(&cache, &wt, &[swift_b1], 1, &mut rep1, None);
    assert_eq!(rep1["reasons"][0]["reason"], REASON_FIRST_SEEN);

    // Build 2: receipt hit clears breakdowns (`&[]`, `misses = 0`). Report must stay clean with
    // zero bogus `evicted` reasons.
    let mut rep2 = json!({
        "engine": "direct",
        "hits": 1,
        "misses": 0,
        "cacheable_tasks": 1,
        "reasons": [],
    });
    let mut exp2 = json!({ "hits": 1, "misses": 0, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain(&cache, &wt, &[], 0, &mut rep2, Some(&mut exp2));
    assert_eq!(rep2["reasons"].as_array().unwrap().len(), 0);
    assert_eq!(exp2["top_causes"].as_array().unwrap().len(), 0);
}

#[test]
fn explicit_modules_pcm_hash_preserved_across_hit_and_never_outranks_source_edit() {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&wt).unwrap();

    // Build 1: explicit-modules miss with `pcm_hash = Some(...)`.
    let mut b1 = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftFrontendEmitModule,
        ActionCacheOutcome::Miss,
    );
    b1.pcm_hash = Some("aa11bb22cc33dd44".to_string());
    let shared_whole_key = "whole-key-build1".to_string();
    b1.digest = shared_whole_key.clone();

    let mut rep1 = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    enrich_direct_cache_report_and_explain(&cache, &wt, &[b1.clone()], 1, &mut rep1, None);
    assert_eq!(rep1["reasons"][0]["reason"], REASON_FIRST_SEEN);

    // Build 2: whole-target CAS hit (`pcm_hash = None`, same `digest`). Ledger must preserve
    // Build 1's `pcm_hash` instead of clobbering it with `None`.
    let mut b2 = b1.clone();
    b2.pcm_hash = None;
    b2.outcome = ActionCacheOutcome::Hit;
    let mut rep2 = json!({ "engine": "direct", "hits": 1, "misses": 0 });
    enrich_direct_cache_report_and_explain(&cache, &wt, &[b2], 0, &mut rep2, None);

    // Build 3: source edit + explicit-modules miss (`pcm_hash = Some(new_pcm)`). Primary reason
    // MUST be `source_inputs_changed`, never `pcm_hash_changed`.
    let mut b3 = b1;
    b3.source_inputs
        .insert("Sources/App.swift".into(), "edited-hash-9999".into());
    b3.pcm_hash = Some("ff99ee88dd77cc66".to_string());
    b3.digest = "whole-key-build3".to_string();
    b3.outcome = ActionCacheOutcome::Miss;

    let mut rep3 = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    enrich_direct_cache_report_and_explain(&cache, &wt, &[b3], 1, &mut rep3, None);
    assert_eq!(rep3["reasons"][0]["reason"], REASON_SOURCE_INPUTS_CHANGED);
    assert_eq!(
        rep3["action_diffs"][0]["primary_reason"],
        REASON_SOURCE_INPUTS_CHANGED
    );
}

#[test]
fn direct_attribution_surfaces_truncation_and_preserves_direct_cas_miss_without_mislabeling() {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&wt).unwrap();

    let clang_app = sample_direct_breakdown(
        "clang:App:Sources/Shared.c",
        "App",
        ActionKind::ClangCompile,
        ActionCacheOutcome::Miss,
    );
    let mut clang_widget = sample_direct_breakdown(
        "clang:AppWidget:Sources/Shared.c",
        "AppWidget",
        ActionKind::ClangCompile,
        ActionCacheOutcome::Miss,
    );
    clang_widget.normalized_argv.push("-DWIDGET=1".into());
    clang_widget.digest = clang_widget.compute_structured_digest();

    // 2 attributed misses + 3 truncated + 1 residual compile miss = 6 total misses.
    let mut rep = json!({
        "engine": "direct",
        "hits": 0,
        "misses": 6,
        "tasks_compiled": 6,
        "reasons": [{ "reason": "direct_cas_miss", "count": 6 }],
    });
    let mut exp = json!({ "hits": 0, "misses": 6, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain_with_input(
        &DirectCacheExplainInput {
            cache_base: &cache,
            worktree: &wt,
            breakdowns: &[clang_app, clang_widget],
            total_misses: 6,
            truncated_count: 3,
            ledger_access: DirectLedgerAccess::ReadWrite,
        },
        &mut rep,
        Some(&mut exp),
    );
    assert_eq!(rep["action_breakdowns_truncated"], 3);
    assert!(rep["by_target"].get("App").is_some());
    assert!(rep["by_target"].get("AppWidget").is_some());

    let reasons = rep["reasons"].as_array().unwrap();
    let reason_map: std::collections::BTreeMap<&str, u64> = reasons
        .iter()
        .map(|r| (r["reason"].as_str().unwrap(), r["count"].as_u64().unwrap()))
        .collect();
    assert_eq!(reason_map.get(REASON_FIRST_SEEN), Some(&2));
    assert_eq!(reason_map.get(REASON_ACTION_BREAKDOWNS_TRUNCATED), Some(&3));
    assert_eq!(reason_map.get("direct_cas_miss"), Some(&1));
    assert!(
        !reason_map.contains_key("direct_non_action_plan_miss"),
        "truncated/compile misses must never be mislabeled as non-action-plan resource misses: {reason_map:?}"
    );
    let total_reason_count: u64 = reason_map.values().sum();
    assert_eq!(total_reason_count, 6);
}

#[test]
fn direct_action_ledger_hardening_rejects_oversized_and_symlink_evicts_stale_only_and_handles_concurrency(
) {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let ledger_path = tmp.path().join("ledger-direct.json");

    // 1. Oversized file fails closed on load_with_limit.
    let small_bd = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftCompileDriver,
        ActionCacheOutcome::Miss,
    );
    DirectActionLedger::store_merged(&ledger_path, std::slice::from_ref(&small_bd)).unwrap();
    assert_eq!(DirectActionLedger::load(&ledger_path).actions.len(), 1);
    assert!(
        DirectActionLedger::load_with_limit(&ledger_path, 16)
            .actions
            .is_empty(),
        "oversized ledger must fail closed to empty default"
    );

    // 2. Symlinked ledger fails closed on both load and store_merged.
    #[cfg(unix)]
    {
        let sym_path = tmp.path().join("sym-ledger.json");
        std::os::unix::fs::symlink(&ledger_path, &sym_path).unwrap();
        assert!(
            DirectActionLedger::load(&sym_path).actions.is_empty(),
            "symlinked ledger must fail closed on load"
        );
        assert!(
            DirectActionLedger::store_merged(&sym_path, std::slice::from_ref(&small_bd)).is_err(),
            "store_merged must refuse overwriting symlink target"
        );
    }

    // 3. Stale-only eviction: pre-populate with MAX_DIRECT_LEDGER_ACTIONS stale `swift:Old*`
    //    keys, then write new `clang:App:New.c` (which sorts BEFORE `swift:*`!). New `clang:*`
    //    must NEVER be evicted; stale `swift:Old*` must be evicted instead.
    let evict_path = tmp.path().join("evict-direct.json");
    let mut full_ledger = DirectActionLedger::default();
    for i in 0..MAX_DIRECT_LEDGER_ACTIONS {
        let id = format!("swift:OldTarget{i:04}:OldMod");
        let bd = sample_direct_breakdown(
            &id,
            "OldTarget",
            ActionKind::SwiftCompileDriver,
            ActionCacheOutcome::Hit,
        );
        full_ledger.actions.insert(id, bd);
    }
    fs::write(&evict_path, serde_json::to_vec(&full_ledger).unwrap()).unwrap();
    let fresh_clang = sample_direct_breakdown(
        "clang:App:Sources/Fresh.c",
        "App",
        ActionKind::ClangCompile,
        ActionCacheOutcome::Miss,
    );
    DirectActionLedger::store_merged(&evict_path, std::slice::from_ref(&fresh_clang)).unwrap();
    let after_evict = DirectActionLedger::load(&evict_path);
    assert_eq!(after_evict.actions.len(), MAX_DIRECT_LEDGER_ACTIONS);
    assert!(
        after_evict
            .actions
            .contains_key("clang:App:Sources/Fresh.c"),
        "fresh clang entry must survive eviction of stale prior keys"
    );
    assert!(
        !after_evict
            .actions
            .contains_key("swift:OldTarget0000:OldMod"),
        "stale prior key should be evicted"
    );

    // 4. Concurrent writers under ActivityLock produce valid JSON with zero lost writes.
    let conc_path = tmp.path().join("concurrent-direct.json");
    std::thread::scope(|s| {
        for tid in 0..4usize {
            let p = conc_path.clone();
            s.spawn(move || {
                for j in 0..8usize {
                    let id = format!("clang:T{tid}:file_{j}.c");
                    let bd = sample_direct_breakdown(
                        &id,
                        &format!("T{tid}"),
                        ActionKind::ClangCompile,
                        ActionCacheOutcome::Miss,
                    );
                    DirectActionLedger::store_merged(&p, &[bd]).unwrap();
                }
            });
        }
    });
    let final_conc = DirectActionLedger::load(&conc_path);
    assert_eq!(
        final_conc.actions.len(),
        32,
        "all 4x8 concurrent ledger writes must be preserved without corruption or lost updates"
    );
}

#[test]
fn direct_action_ledger_enforces_byte_budget_symmetrically_on_write_and_read() {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("budget-direct.json");
    let budget: u64 = 2048;

    // Seed with several stale prior entries that together sit under the budget.
    let stale: Vec<_> = (0..3)
        .map(|i| {
            sample_direct_breakdown(
                &format!("swift:Old{i}:Old{i}"),
                "Old",
                ActionKind::SwiftCompileDriver,
                ActionCacheOutcome::Hit,
            )
        })
        .collect();
    DirectActionLedger::store_merged_with_limits(&path, &stale, MAX_DIRECT_LEDGER_ACTIONS, budget)
        .unwrap();
    assert!(fs::metadata(&path).unwrap().len() <= budget);

    // Now write a batch of new hits + 1 fresh miss whose combined serialized size exceeds `budget`.
    // Stale keys must be evicted first, then hits before the miss, and the written file MUST stay
    // `<= budget` so `load_status_with_limit(path, budget)` always loads cleanly.
    let mut next_batch: Vec<_> = (0..6)
        .map(|i| {
            let mut bd = sample_direct_breakdown(
                &format!("clang:App:hit_{i}.c"),
                "App",
                ActionKind::ClangCompile,
                ActionCacheOutcome::Hit,
            );
            bd.normalized_argv.push(format!("-DPAD={}", "x".repeat(80)));
            bd
        })
        .collect();
    let fresh_miss = sample_direct_breakdown(
        "swift:App:ImportantMiss",
        "App",
        ActionKind::SwiftCompileDriver,
        ActionCacheOutcome::Miss,
    );
    next_batch.push(fresh_miss);

    DirectActionLedger::store_merged_with_limits(
        &path,
        &next_batch,
        MAX_DIRECT_LEDGER_ACTIONS,
        budget,
    )
    .unwrap();

    let written_len = fs::metadata(&path).unwrap().len();
    assert!(
        written_len <= budget,
        "written ledger ({written_len} bytes) must stay <= budget ({budget} bytes)"
    );
    match DirectActionLedger::load_status_with_limit(&path, budget) {
        DirectLedgerLoadStatus::Loaded(loaded) => {
            assert!(
                loaded.actions.contains_key("swift:App:ImportantMiss"),
                "fresh miss must be prioritized over stale keys and hits during byte eviction: {:?}",
                loaded.actions.keys().collect::<Vec<_>>()
            );
            assert!(
                !loaded.actions.contains_key("swift:Old0:Old0"),
                "stale prior key should be evicted before current build entries"
            );
        }
        other => panic!("expected Loaded ledger within byte budget, got {other:?}"),
    }
}

#[test]
fn direct_attribution_reports_ledger_unavailable_for_oversized_corrupt_or_symlink_ledger() {
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let wt_corrupt = tmp.path().join("repo-corrupt");
    let wt_oversized = tmp.path().join("repo-oversized");
    fs::create_dir_all(&wt_corrupt).unwrap();
    fs::create_dir_all(&wt_oversized).unwrap();

    let miss_bd = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftCompileDriver,
        ActionCacheOutcome::Miss,
    );

    // 1. Corrupt JSON ledger -> `ledger_unavailable` (NEVER `first_seen`).
    let corrupt_path = direct_ledger_path(&cache, &repo_family_id(&wt_corrupt));
    fs::create_dir_all(corrupt_path.parent().unwrap()).unwrap();
    fs::write(&corrupt_path, b"{not-valid-json").unwrap();
    assert!(matches!(
        DirectActionLedger::load_status(&corrupt_path),
        DirectLedgerLoadStatus::Unavailable(LedgerUnavailable::Unreadable(_))
    ));
    let mut rep_corrupt = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    let mut exp_corrupt = json!({ "hits": 0, "misses": 1, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain(
        &cache,
        &wt_corrupt,
        std::slice::from_ref(&miss_bd),
        1,
        &mut rep_corrupt,
        Some(&mut exp_corrupt),
    );
    const UNREADABLE_ADVICE: &str = "Prior Direct action ledger was unreadable (oversized, symlink/non-regular, or corrupt JSON); misses could not be diffed against the previous build.";
    assert_eq!(
        rep_corrupt["reasons"][0]["reason"], REASON_LEDGER_UNAVAILABLE,
        "corrupt ledger must report ledger_unavailable instead of first_seen: {rep_corrupt}"
    );
    assert_eq!(rep_corrupt["reasons"][0]["advice"], UNREADABLE_ADVICE);
    assert_eq!(
        rep_corrupt["by_target"]["App"]["reasons"][0]["advice"],
        UNREADABLE_ADVICE
    );
    assert_eq!(
        rep_corrupt["action_diffs"][0]["primary_reason"],
        REASON_LEDGER_UNAVAILABLE
    );
    assert_eq!(
        exp_corrupt["top_causes"][0]["reason"],
        REASON_LEDGER_UNAVAILABLE
    );
    assert!(format_human(&rep_corrupt).contains(REASON_LEDGER_UNAVAILABLE));

    // 2. Oversized file (> 16 MiB) -> `ledger_unavailable` (NEVER `first_seen`).
    let oversized_path = direct_ledger_path(&cache, &repo_family_id(&wt_oversized));
    fs::create_dir_all(oversized_path.parent().unwrap()).unwrap();
    {
        let f = fs::File::create(&oversized_path).unwrap();
        f.set_len(MAX_DIRECT_LEDGER_BYTES + 1).unwrap();
    }
    assert!(matches!(
        DirectActionLedger::load_status(&oversized_path),
        DirectLedgerLoadStatus::Unavailable(LedgerUnavailable::Unreadable(_))
    ));
    let mut rep_over = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    enrich_direct_cache_report_and_explain(
        &cache,
        &wt_oversized,
        std::slice::from_ref(&miss_bd),
        1,
        &mut rep_over,
        None,
    );
    assert_eq!(
        rep_over["reasons"][0]["reason"], REASON_LEDGER_UNAVAILABLE,
        "oversized ledger must report ledger_unavailable instead of first_seen: {rep_over}"
    );

    // 3. Pure attribution check with zero truncated misses + 2 non-compile signing misses:
    //    no bogus `action_breakdowns_truncated` when hits overflowed without dropping misses.
    let hit_bd = sample_direct_breakdown(
        "clang:App:Sources/Cached.c",
        "App",
        ActionKind::ClangCompile,
        ActionCacheOutcome::Hit,
    );
    let attr = build_direct_breakdown_attribution_with_truncation(
        &std::collections::BTreeMap::new(),
        &[hit_bd],
        2,
        0,
        Some("direct_non_compile_miss"),
    );
    assert_eq!(attr.reasons.len(), 1);
    assert_eq!(attr.reasons[0]["reason"], "direct_non_compile_miss");
    assert_eq!(attr.reasons[0]["count"], 2);
}

#[test]
fn read_only_and_untrusted_explain_never_create_or_mutate_shared_ledgers() {
    use crate::local_pipeline::direct::should_persist_cache_explain_ledger;
    use crate::JobSecurityCapabilities;
    use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKind};

    // 1. Policy matrix: only trusted writable builds persist `<cache_base>/cache-explain/`.
    assert!(should_persist_cache_explain_ledger(
        JobSecurityCapabilities::from_local_flags(false, false)
    ));
    assert!(!should_persist_cache_explain_ledger(
        JobSecurityCapabilities::from_local_flags(true, false)
    ));
    assert!(!should_persist_cache_explain_ledger(
        JobSecurityCapabilities {
            read_only_cache: true,
            lock_hooks_and_plugins: false,
            hosted_ephemeral_vm: false,
            reusable_vm: false,
        }
    ));
    assert!(!should_persist_cache_explain_ledger(
        JobSecurityCapabilities {
            read_only_cache: false,
            lock_hooks_and_plugins: true,
            hosted_ephemeral_vm: false,
            reusable_vm: false,
        }
    ));

    // 2. Direct explain path with `DirectLedgerAccess::Isolated` on a fresh cache_base creates
    //    ZERO files or directories under `<cache_base>/cache-explain/`.
    let tmp = tempfile::tempdir().unwrap();
    let cache_fresh = tmp.path().join("cache-fresh");
    let wt = tmp.path().join("wt");
    fs::create_dir_all(&cache_fresh).unwrap();
    fs::create_dir_all(&wt).unwrap();

    let mut bd1 = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftFrontendEmitModule,
        ActionCacheOutcome::Miss,
    );
    bd1.normalized_argv.push("-DTRUSTED_SECRET_FLAG=1".into());
    bd1.digest = bd1.compute_structured_digest();
    let mut rep_fresh = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    let mut exp_fresh = json!({ "hits": 0, "misses": 1, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain_with_input(
        &DirectCacheExplainInput {
            cache_base: &cache_fresh,
            worktree: &wt,
            breakdowns: std::slice::from_ref(&bd1),
            total_misses: 1,
            truncated_count: 0,
            ledger_access: DirectLedgerAccess::Isolated,
        },
        &mut rep_fresh,
        Some(&mut exp_fresh),
    );
    const ISOLATED_ADVICE: &str = "Isolated or untrusted builds do not read the shared Direct action ledger by design; misses could not be diffed against a prior build.";
    assert_eq!(
        rep_fresh["reasons"][0]["reason"], REASON_LEDGER_UNAVAILABLE,
        "isolated Direct explain must report ledger_unavailable instead of first_seen: {rep_fresh}"
    );
    assert_eq!(rep_fresh["reasons"][0]["advice"], ISOLATED_ADVICE);
    assert_eq!(
        rep_fresh["by_target"]["App"]["reasons"][0]["advice"],
        ISOLATED_ADVICE
    );
    assert_eq!(
        rep_fresh["action_diffs"][0]["field_details"]["ledger_unavailable"],
        "isolated"
    );
    assert_eq!(
        exp_fresh["top_causes"][0]["reason"],
        REASON_LEDGER_UNAVAILABLE
    );
    assert!(
        !cache_fresh.join("cache-explain").exists(),
        "isolated Direct explain must not create <cache_base>/cache-explain/"
    );

    // Hits under `DirectLedgerAccess::Isolated` remain hits (never tagged `ledger_unavailable`).
    let bd_hit = sample_direct_breakdown(
        "swift:App:HitTarget",
        "App",
        ActionKind::SwiftFrontendEmitModule,
        ActionCacheOutcome::Hit,
    );
    let mut rep_hit = json!({ "engine": "direct", "hits": 1, "misses": 0 });
    enrich_direct_cache_report_and_explain_with_input(
        &DirectCacheExplainInput {
            cache_base: &cache_fresh,
            worktree: &wt,
            breakdowns: std::slice::from_ref(&bd_hit),
            total_misses: 0,
            truncated_count: 0,
            ledger_access: DirectLedgerAccess::Isolated,
        },
        &mut rep_hit,
        None,
    );
    assert_eq!(rep_hit["reasons"].as_array().unwrap().len(), 0);
    assert_eq!(rep_hit["by_target"]["App"]["hits"], 1);
    assert_eq!(rep_hit["by_target"]["App"]["misses"], 0);

    // 3. Direct explain path with `DirectLedgerAccess::Isolated` against an existing trusted
    //    ledger NEITHER reads trusted flags into untrusted reports NOR modifies any file under
    //    `<cache_base>/cache-explain/`.
    let cache_seeded = tmp.path().join("cache-seeded");
    fs::create_dir_all(&cache_seeded).unwrap();
    let mut rep_seed = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    enrich_direct_cache_report_and_explain(
        &cache_seeded,
        &wt,
        std::slice::from_ref(&bd1),
        1,
        &mut rep_seed,
        None,
    );
    let explain_dir = cache_seeded.join("cache-explain");
    let ledger_file = direct_ledger_path(&cache_seeded, &repo_family_id(&wt));
    let before_bytes = fs::read(&ledger_file).unwrap();
    let before_entries: std::collections::BTreeSet<String> = fs::read_dir(&explain_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    let mut bd2 = sample_direct_breakdown(
        "swift:App:App",
        "App",
        ActionKind::SwiftFrontendEmitModule,
        ActionCacheOutcome::Miss,
    );
    bd2.normalized_argv.push("-DUNTRUSTED_FLAG".into());
    bd2.digest = bd2.compute_structured_digest();
    let mut rep_ro = json!({ "engine": "direct", "hits": 0, "misses": 1 });
    let mut exp_ro = json!({ "hits": 0, "misses": 1, "by_target": [], "top_causes": [] });
    enrich_direct_cache_report_and_explain_with_input(
        &DirectCacheExplainInput {
            cache_base: &cache_seeded,
            worktree: &wt,
            breakdowns: std::slice::from_ref(&bd2),
            total_misses: 1,
            truncated_count: 0,
            ledger_access: DirectLedgerAccess::Isolated,
        },
        &mut rep_ro,
        Some(&mut exp_ro),
    );
    assert_eq!(
        rep_ro["reasons"][0]["reason"], REASON_LEDGER_UNAVAILABLE,
        "isolated Direct explain must report ledger_unavailable instead of first_seen: {rep_ro}"
    );
    assert_eq!(rep_ro["reasons"][0]["advice"], ISOLATED_ADVICE);
    assert_eq!(
        rep_ro["by_target"]["App"]["reasons"][0]["advice"],
        ISOLATED_ADVICE
    );
    assert_eq!(
        rep_ro["action_diffs"][0]["field_details"]["ledger_unavailable"],
        "isolated"
    );
    assert_eq!(exp_ro["top_causes"][0]["reason"], REASON_LEDGER_UNAVAILABLE);
    let human_ro = format_human(&rep_ro);
    assert!(human_ro.contains(ISOLATED_ADVICE), "{human_ro}");
    assert!(!human_ro.contains("corrupt JSON"), "{human_ro}");
    let rep_json = rep_ro.to_string();
    let exp_json = exp_ro.to_string();
    assert!(
        !rep_json.contains("TRUSTED_SECRET_FLAG") && !exp_json.contains("TRUSTED_SECRET_FLAG"),
        "isolated Direct explain must never leak trusted -D flags from prior ledger: rep={rep_json} exp={exp_json}"
    );
    assert_eq!(
        fs::read(&ledger_file).unwrap(),
        before_bytes,
        "isolated Direct explain must never modify the trusted DirectActionLedger"
    );
    let after_entries: std::collections::BTreeSet<String> = fs::read_dir(&explain_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        after_entries, before_entries,
        "isolated Direct explain must not create lock or temp files under cache-explain/"
    );

    // 4. xcodebuild explain_read_only path never creates or mutates `<cache_base>/cache-explain/`.
    let xb_cache = tmp.path().join("xb-cache");
    let dd = tmp.path().join("dd");
    fs::create_dir_all(&xb_cache).unwrap();
    fs::create_dir_all(&dd).unwrap();
    let xb_ledger = ledger_path(&xb_cache, &repo_family_id(&wt));
    let dec = KeyDecoder::for_xcode("", &xb_cache.join("cas-l1"));
    let log = format!(
        "CompileC {dd}/o {wt}/A.m normal arm64 (in target 'App' from project 'App')\n\
         note: Cache miss for key: 0~AAAA\n",
        dd = dd.display(),
        wt = wt.display(),
    );
    let rep_xb = explain_read_only(&ExplainInputs {
        log: &log,
        worktree: &wt,
        derived_data: &dd,
        cache_base: &xb_cache,
        decoder: &dec,
        ledger_path: &xb_ledger,
        build_env: &HashMap::new(),
        dropped_env: &[],
    });
    assert_eq!(rep_xb["misses"], 1);
    assert!(
        !xb_cache.join("cache-explain").exists(),
        "xcodebuild explain_read_only must not create <cache_base>/cache-explain/"
    );
}
