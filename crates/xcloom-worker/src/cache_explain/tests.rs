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
