use super::*;

fn opt(name: &str, default: &str, tool: &str, rule_hash: &str) -> ParsedToolOption {
    ParsedToolOption {
        name: name.into(),
        default: default.into(),
        tool: tool.into(),
        rule_hash: rule_hash.into(),
        conditions: Vec::new(),
    }
}

fn changed(
    table_default: &str,
    live_default: &str,
    table_tool: &str,
    table_rule_hash: &str,
    live_rule_hash: &str,
) -> OptionDrift {
    OptionDrift::Changed {
        table_default: table_default.into(),
        live_default: live_default.into(),
        table_tool: table_tool.into(),
        table_rule_hash: table_rule_hash.into(),
        live_rule_hash: live_rule_hash.into(),
    }
}

#[test]
fn diff_reports_added_removed_and_changed_options_only() {
    let table: [(&str, &str, &str, &str, &[&str]); 5] = [
        ("SAME", "NO", "Clang", "1111111111111111", &[]),
        ("NEW_DEFAULT", "NO", "Clang", "2222222222222222", &[]),
        ("MOVED", "", "Clang", "3333333333333333", &[]),
        (
            "REMAPPED",
            "",
            "AssetCatalogCompiler",
            "4444444444444444",
            &[],
        ),
        ("GONE", "$(ENABLE_GONE)", "Ld", "5555555555555555", &[]),
    ];
    let live = [
        opt("SAME", "NO", "Clang", "1111111111111111"),
        opt("NEW_DEFAULT", "YES", "Clang", "2222222222222222"),
        opt("MOVED", "", "Ld", "3333333333333333"),
        opt("REMAPPED", "", "AssetCatalogCompiler", "aaaaaaaaaaaaaaaa"),
        opt(
            "ADDED",
            "$(ENABLE_ADDED) ${OTHER}_$(variant)",
            "Swift",
            "6666666666666666",
        ),
    ];
    let got = diff_tool_options(&table, &live);
    let rows: Vec<(&str, &str, &OptionDrift)> = got
        .iter()
        .map(|d| (d.name.as_str(), d.tool.as_str(), &d.drift))
        .collect();
    assert_eq!(
        rows,
        [
            (
                "ADDED",
                "Swift",
                &OptionDrift::Added {
                    default: "$(ENABLE_ADDED) ${OTHER}_$(variant)".into()
                }
            ),
            (
                "GONE",
                "Ld",
                &OptionDrift::Removed {
                    default: "$(ENABLE_GONE)".into()
                }
            ),
            // The active Xcode's tool, and the table's in the drift.
            (
                "MOVED",
                "Ld",
                &changed("", "", "Clang", "3333333333333333", "3333333333333333")
            ),
            (
                "NEW_DEFAULT",
                "Clang",
                &changed("NO", "YES", "Clang", "2222222222222222", "2222222222222222")
            ),
            (
                "REMAPPED",
                "AssetCatalogCompiler",
                &changed(
                    "",
                    "",
                    "AssetCatalogCompiler",
                    "4444444444444444",
                    "aaaaaaaaaaaaaaaa"
                )
            ),
        ]
    );
    assert!(diff_tool_options(&table[..1], &live[..1]).is_empty());
}

/// A specification set: its directory under `SharedFrameworks` and `(name, default, tool)` rows.
type SpecSet<'a> = (&'a str, &'a [(&'a str, &'a str, &'a str)]);

/// A fake Xcode at `root` (`Xcode.app/Contents/...`) with one specification set per entry of
/// `sets` (relative directory under `SharedFrameworks`, and the options of each tool).
fn fake_xcode(root: &Path, build: Option<&str>, sets: &[SpecSet<'_>]) -> PathBuf {
    let contents = root.join("Xcode.app/Contents");
    let dd = contents.join("Developer");
    fs::create_dir_all(&dd).unwrap();
    if let Some(build) = build {
        fs::write(
            contents.join("version.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ProductBuildVersion</key><string>{build}</string></dict></plist>"#
            ),
        )
        .unwrap();
    }
    for (rel, options) in sets {
        let dir = contents.join("SharedFrameworks").join(rel);
        fs::create_dir_all(&dir).unwrap();
        for file in TOOL_SPEC_FILES {
            let tool = file.trim_end_matches(".xcspec");
            let is_core = super::super::xcspec::CORE_TOOL_SPEC_FILES.contains(file);
            if !is_core {
                fs::write(dir.join(file), "()").unwrap();
                continue;
            }
            let opts: String = options
                .iter()
                .filter(|(_, _, t)| *t == tool)
                .map(|(n, d, _)| {
                    format!(
                        "{{ Name = {n}; Type = String; DefaultValue = \"{d}\"; CommandLineArgs = (\"-x\", \"$(value)\"); }},"
                    )
                })
                .collect();
            fs::write(
                dir.join(file),
                format!(
                    "( {{ Identifier = test.{tool}; Type = Compiler; Options = ( {opts} ); }} )"
                ),
            )
            .unwrap();
        }
    }
    dd
}

/// A Command Line Tools developer directory under `root` (`Library/Developer/CommandLineTools`).
fn command_line_tools(root: &Path) -> PathBuf {
    let dd = root.join("Library/Developer/CommandLineTools");
    fs::create_dir_all(dd.join("usr/bin")).unwrap();
    dd
}

const SWIFTBUILD_SET: &str =
    "SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/Resources";
const XCBUILD_SET: &str =
    "XCBuild.framework/Versions/A/PlugIns/XCBBuildService.bundle/Contents/Resources";

#[test]
fn check_xcode_at_reads_every_spec_set_and_fails_closed_when_unreadable() {
    let td = tempfile::tempdir().unwrap();

    // No version.plist outside an `.app`: Command Line Tools or nothing; not an Xcode to compare.
    let clt = command_line_tools(td.path());
    assert_eq!(check_xcode_at(&clt), ActiveXcodeSpecs::NoXcode);
    assert_eq!(
        check_xcode_at(&td.path().join("nowhere/Contents/Developer")),
        ActiveXcodeSpecs::NoXcode
    );

    // An `.app`'s `Contents/Developer` whose `version.plist` is missing, malformed or names no
    // build is an Xcode that cannot be checked: it fails closed.
    let plistless = fake_xcode(&td.path().join("plistless"), None, &[]);
    let malformed = fake_xcode(&td.path().join("malformed"), Some("99A1"), &[]);
    let malformed_plist = malformed.parent().unwrap().join("version.plist");
    fs::write(&malformed_plist, "not a plist").unwrap();
    let nameless = fake_xcode(&td.path().join("nameless"), Some(""), &[]);
    for (dd, why) in [
        (&plistless, "version.plist"),
        (&malformed, "version.plist"),
        (&nameless, "names no ProductBuildVersion"),
    ] {
        assert!(
            matches!(
                check_xcode_at(dd),
                ActiveXcodeSpecs::Unreadable { ref xcode_build, ref reason }
                    if xcode_build == UNKNOWN_XCODE_BUILD && reason.contains(why)
            ),
            "{}: {:?}",
            dd.display(),
            check_xcode_at(dd)
        );
    }
    // A `version.plist` beside a developer directory outside an `.app` is read the same way.
    fs::write(clt.parent().unwrap().join("version.plist"), "not a plist").unwrap();
    assert!(matches!(
        check_xcode_at(&clt),
        ActiveXcodeSpecs::Unreadable { .. }
    ));

    // A build system's directory that cannot be listed fails closed instead of being skipped:
    // its copy could hold the options that differ.
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "YES", "Clang")];
    let unlistable = fake_xcode(
        &td.path().join("unlistable"),
        Some("99A1"),
        &[(SWIFTBUILD_SET, set)],
    );
    let xcbuild = unlistable
        .parent()
        .unwrap()
        .join("SharedFrameworks/XCBuild.framework");
    fs::write(&xcbuild, "not a directory").unwrap();
    assert!(
        matches!(
            check_xcode_at(&unlistable),
            ActiveXcodeSpecs::Unreadable { ref xcode_build, ref reason }
                if xcode_build == "99A1" && reason.contains("XCBuild.framework")
        ),
        "{:?}",
        check_xcode_at(&unlistable)
    );
    // Without that build system at all, the other is compared.
    fs::remove_file(&xcbuild).unwrap();
    assert!(matches!(
        check_xcode_at(&unlistable),
        ActiveXcodeSpecs::Compared { spec_sets: 1, .. }
    ));

    // An Xcode whose specifications are not where the engine looks fails closed.
    let moved = fake_xcode(&td.path().join("moved"), Some("99A1"), &[]);
    assert!(matches!(
        check_xcode_at(&moved),
        ActiveXcodeSpecs::Unreadable { ref xcode_build, ref reason }
            if xcode_build == "99A1" && reason.contains("Swift.xcspec")
    ));

    // Two build systems: XCBuild's copy differs (an extra option), SwiftBuild's does not.
    let base: &[(&str, &str, &str)] = &[
        ("CLANG_ENABLE_MODULES", "YES", "Clang"),
        ("OTHER_SWIFT_FLAGS", "", "Swift"),
    ];
    let extra: &[(&str, &str, &str)] = &[
        ("CLANG_ENABLE_MODULES", "YES", "Clang"),
        ("OTHER_SWIFT_FLAGS", "", "Swift"),
        ("XCLOOM_TEST_NEW_OPTION", "YES", "Ld"),
    ];
    let dd = fake_xcode(
        &td.path().join("two"),
        Some("99A1"),
        &[(SWIFTBUILD_SET, base), (XCBUILD_SET, extra)],
    );
    let ActiveXcodeSpecs::Compared {
        xcode_build,
        spec_sets,
        options,
        drift,
        ..
    } = check_xcode_at(&dd)
    else {
        panic!("{:?}", check_xcode_at(&dd));
    };
    assert_eq!((xcode_build.as_str(), spec_sets, options), ("99A1", 2, 2));
    let find = |n: &str| drift.iter().find(|d| d.name == n).map(|d| &d.drift);
    assert!(
        matches!(
            find("CLANG_ENABLE_MODULES"),
            Some(OptionDrift::Changed {
                table_default,
                live_default,
                table_tool,
                table_rule_hash,
                live_rule_hash,
            }) if table_default == "NO"
                && live_default == "YES"
                && table_tool == "Clang"
                && table_rule_hash != live_rule_hash
        ),
        "{:?}",
        find("CLANG_ENABLE_MODULES")
    );
    // Synthetic CommandLineArgs differs from the real Xcode rule closure, so even with matching
    // name, default and tool, rule-closure drift is detected.
    assert!(
        matches!(
            find("OTHER_SWIFT_FLAGS"),
            Some(OptionDrift::Changed {
                table_default,
                live_default,
                table_tool,
                table_rule_hash,
                live_rule_hash,
            }) if table_default.is_empty()
                && live_default.is_empty()
                && table_tool == "Swift"
                && table_rule_hash != live_rule_hash
        ),
        "{:?}",
        find("OTHER_SWIFT_FLAGS")
    );
    assert_eq!(
        find("XCLOOM_TEST_NEW_OPTION"),
        Some(&OptionDrift::Added {
            default: "YES".into()
        }),
        "an option only one build system's copy declares still counts"
    );
    assert!(matches!(
        find("GCC_OPTIMIZATION_LEVEL"),
        Some(OptionDrift::Removed { .. })
    ));
    // Identical copies are read once.
    let same = fake_xcode(
        &td.path().join("same"),
        Some("99A1"),
        &[(SWIFTBUILD_SET, base), (XCBUILD_SET, base)],
    );
    assert!(matches!(
        check_xcode_at(&same),
        ActiveXcodeSpecs::Compared { spec_sets: 1, .. }
    ));
}

#[test]
fn completed_comparisons_are_cached_on_disk_per_xcode_build() {
    let td = tempfile::tempdir().unwrap();
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "YES", "Clang")];
    let dd = fake_xcode(td.path(), Some("99A1"), &[(SWIFTBUILD_SET, set)]);
    let cache = td.path().join("cache");
    let mtime = version_plist_mtime(&dd);
    let file = cache_file(&cache, &dd, "99A1", mtime);
    let first = load_or_compare(&dd, "99A1", Some(&file));
    assert!(matches!(first, ActiveXcodeSpecs::Compared { .. }));
    assert!(file.is_file());

    // A second run reads the verified disk cache instead of re-reading Xcode specifications
    // (proven by removing the spec files from disk after caching).
    let saved_swift = fs::read_to_string(
        dd.parent()
            .unwrap()
            .join("SharedFrameworks")
            .join(SWIFTBUILD_SET)
            .join("Swift.xcspec"),
    )
    .unwrap();
    fs::remove_file(
        dd.parent()
            .unwrap()
            .join("SharedFrameworks")
            .join(SWIFTBUILD_SET)
            .join("Swift.xcspec"),
    )
    .unwrap();
    assert_eq!(load_or_compare(&dd, "99A1", Some(&file)), first);
    fs::write(
        dd.parent()
            .unwrap()
            .join("SharedFrameworks")
            .join(SWIFTBUILD_SET)
            .join("Swift.xcspec"),
        saved_swift,
    )
    .unwrap();

    // Tampering with the cache file (replacing with an unverified marker or mutating any cached
    // rule body flag) MUST fail self-verification and re-parse from the active Xcode instead of
    // injecting uncertified flags.
    let marker = ActiveXcodeSpecs::Compared {
        xcode_build: "99A1".into(),
        spec_sets: 7,
        options: 7,
        drift: Vec::new(),
        spec_block_drift: Vec::new(),
    };
    fs::write(&file, serde_json::to_vec(&marker).unwrap()).unwrap();
    assert_eq!(
        load_or_compare(&dd, "99A1", Some(&file)),
        first,
        "unverified marker cache JSON must be rejected and re-parsed from Xcode"
    );

    let mut tampered: DiskSpecCacheEntry =
        serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let clang_opt = tampered.rules_by_set[0]
        .options
        .get_mut("CLANG_ENABLE_MODULES")
        .expect("cached CLANG_ENABLE_MODULES rule");
    clang_opt.defs[0].dict.insert(
        "CommandLineFlag".to_string(),
        super::super::xcspec::SpecValue::String("-finjected-evil-flag".to_string()),
    );
    assert!(
        !verify_disk_cache_entry(&tampered, "99A1"),
        "tampered rule body must fail self-verification"
    );
    fs::write(&file, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let (_, reloaded_stores) = load_or_compare_with_rules(&dd, "99A1", Some(&file));
    let reloaded_opt = reloaded_stores
        .first()
        .expect("re-parsed store")
        .options
        .get("CLANG_ENABLE_MODULES")
        .expect("CLANG_ENABLE_MODULES")
        .clone();
    assert!(
        !reloaded_opt.defs[0].dict.contains_key("CommandLineFlag"),
        "tampered flag must never survive reload from disk cache"
    );

    // Colliding `spec_order` between two options of the same tool in the disk cache JSON must
    // fail self-verification.
    let mut tampered_collision: DiskSpecCacheEntry =
        serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let other_opt = tampered_collision.rules_by_set[0]
        .options
        .get("CLANG_ENABLE_MODULES")
        .unwrap()
        .clone();
    tampered_collision.rules_by_set[0]
        .options
        .insert("XCLOOM_DUP_ORDER_OPT".to_string(), other_opt);
    assert!(
        !verify_disk_cache_entry(&tampered_collision, "99A1"),
        "duplicate (tool, spec_order) collision must fail self-verification"
    );

    // Tampering `spec_block_drift` (wiping it to empty) must fail self-verification.
    let mut tampered_blocks: DiskSpecCacheEntry =
        serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    if let ActiveXcodeSpecs::Compared {
        ref mut spec_block_drift,
        ..
    } = tampered_blocks.comparison
    {
        assert!(
            !spec_block_drift.is_empty(),
            "fake xcode fixture has spec_block_drift against full TOOL_SPEC_BLOCKS"
        );
        spec_block_drift.clear();
    }
    assert!(
        !verify_disk_cache_entry(&tampered_blocks, "99A1"),
        "wiped spec_block_drift must fail self-verification"
    );

    // Multi-set (`spec_sets == 2`) disk cache verifies BOTH sets' option + block drift exactly.
    let extra_set: &[(&str, &str, &str)] = &[
        ("CLANG_ENABLE_MODULES", "YES", "Clang"),
        ("XCLOOM_TEST_SET2_OPT", "YES", "Ld"),
    ];
    let dd_two = fake_xcode(
        &td.path().join("two-sets-cache"),
        Some("99A2"),
        &[(SWIFTBUILD_SET, set), (XCBUILD_SET, extra_set)],
    );
    let mtime_two = version_plist_mtime(&dd_two);
    let file_two = cache_file(&cache, &dd_two, "99A2", mtime_two);
    let (two_comp, two_stores) = load_or_compare_with_rules(&dd_two, "99A2", Some(&file_two));
    assert!(matches!(
        two_comp,
        ActiveXcodeSpecs::Compared { spec_sets: 2, .. }
    ));
    assert_eq!(two_stores.len(), 2);
    let valid_two: DiskSpecCacheEntry =
        serde_json::from_slice(&fs::read(&file_two).unwrap()).unwrap();
    assert!(verify_disk_cache_entry(&valid_two, "99A2"));
    let mut dropped_set2 = valid_two.clone();
    dropped_set2.rules_by_set.pop();
    assert!(
        !verify_disk_cache_entry(&dropped_set2, "99A2"),
        "dropping a spec set from rules_by_set must fail self-verification"
    );
    let mut wiped_set2_drift = valid_two;
    if let ActiveXcodeSpecs::Compared { ref mut drift, .. } = wiped_set2_drift.comparison {
        drift.retain(|d| d.name != "XCLOOM_TEST_SET2_OPT");
    }
    assert!(
        !verify_disk_cache_entry(&wiped_set2_drift, "99A2"),
        "dropping set-2 drift from multi-set cache entry must fail self-verification"
    );

    // An entry written for another Xcode build is not trusted.
    assert_eq!(
        load_or_compare(&dd, "99B2", Some(&file)),
        check_xcode_at(&dd),
        "a cache entry recorded for 99A1 answered for 99B2"
    );
    // Every part of the key separates entries.
    for other in [
        cache_file(&cache, &dd, "99B2", mtime),
        cache_file(&cache, &dd, "99A1", mtime + 1),
        cache_file(&cache, &td.path().join("other"), "99A1", mtime),
    ] {
        assert_ne!(other, file);
    }
    assert!(file.starts_with(cache.join(CACHE_VERSION)));
    assert_eq!(table_digest().len(), 64);

    // An unreadable Xcode is not cached.
    let broken = fake_xcode(&td.path().join("broken"), Some("99A1"), &[]);
    let broken_file = cache_file(&cache, &broken, "99A1", version_plist_mtime(&broken));
    assert!(matches!(
        load_or_compare(&broken, "99A1", Some(&broken_file)),
        ActiveXcodeSpecs::Unreadable { .. }
    ));
    assert!(!broken_file.exists());
}

/// The installed Xcode's specifications are read in full; on the Xcode build the table was
/// generated from there is no drift. On Linux there is no Xcode.
#[test]
fn installed_xcode_specs_are_read_and_match_the_table_on_its_build() {
    let Some(dd) = crate::spm_graph::resolve_effective_developer_dir_fast(None) else {
        if cfg!(target_os = "macos") {
            panic!("no active developer directory");
        }
        return;
    };
    match check_xcode_at(&dd) {
        ActiveXcodeSpecs::NoXcode => {
            if cfg!(target_os = "macos") {
                panic!("no Xcode at {}", dd.display());
            }
        }
        ActiveXcodeSpecs::TestAssumeMatched => {
            panic!("check_xcode_at must never return TestAssumeMatched");
        }
        ActiveXcodeSpecs::Unreadable {
            xcode_build,
            reason,
        } => {
            panic!("Xcode {xcode_build} specifications unreadable: {reason}")
        }
        ActiveXcodeSpecs::Compared {
            xcode_build,
            spec_sets,
            options,
            drift,
            spec_block_drift,
        } => {
            eprintln!(
                "xcspec guard: Xcode {xcode_build}: {spec_sets} spec set(s), {options} options, {} option drifted, {} block drifted vs table {TOOL_OPTIONS_XCODE_BUILD}",
                drift.len(),
                spec_block_drift.len()
            );
            assert!(
                spec_sets >= 1 && options > 400,
                "{spec_sets} sets, {options} options"
            );
            if xcode_build == TOOL_OPTIONS_XCODE_BUILD {
                assert_eq!(drift, Vec::new());
                assert_eq!(spec_block_drift, Vec::new());
            }
        }
    }
}

/// Each specification set is read from its own directory only: the bytes hashed to skip a
/// duplicate copy are the bytes parsed, and a file of the same name in a subdirectory is not.
#[test]
fn a_set_is_parsed_from_the_files_it_was_hashed_from() {
    let td = tempfile::tempdir().unwrap();
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "NO", "Clang")];
    let dd = fake_xcode(td.path(), Some("99A1"), &[(SWIFTBUILD_SET, set)]);
    let set_dir = td
        .path()
        .join("Xcode.app/Contents/SharedFrameworks")
        .join(SWIFTBUILD_SET);
    // Sorts before `Swift.xcspec` of the set; a recursive search would read it.
    let decoy = set_dir.join("A");
    fs::create_dir_all(&decoy).unwrap();
    fs::write(
        decoy.join("Swift.xcspec"),
        "( { Identifier = decoy; Type = Compiler; Options = ( { Name = XCLOOM_TEST_DECOY; Type = Boolean; DefaultValue = YES; CommandLineArgs = (\"-decoy\"); }, ); } )",
    )
    .unwrap();
    let ActiveXcodeSpecs::Compared {
        spec_sets, drift, ..
    } = check_xcode_at(&dd)
    else {
        panic!("{:?}", check_xcode_at(&dd));
    };
    assert_eq!(spec_sets, 1);
    assert!(
        drift.iter().all(|d| d.name != "XCLOOM_TEST_DECOY"),
        "{drift:?}"
    );
    // `CLANG_ENABLE_MODULES` was read from `set_dir` (default `NO`, not `Removed`), and its
    // synthetic `CommandLineArgs` differs from the table's rule hash.
    assert!(
        matches!(
            drift
                .iter()
                .find(|d| d.name == "CLANG_ENABLE_MODULES")
                .map(|d| &d.drift),
            Some(OptionDrift::Changed {
                table_default,
                live_default,
                table_rule_hash,
                live_rule_hash,
                ..
            }) if table_default == "NO"
                && live_default == "NO"
                && table_rule_hash != live_rule_hash
        ),
        "{drift:?}"
    );

    // A set whose file is not UTF-8 cannot be read.
    fs::write(set_dir.join("Ld.xcspec"), [0xff, 0xfe, 0x00]).unwrap();
    assert!(matches!(
        check_xcode_at(&dd),
        ActiveXcodeSpecs::Unreadable { ref reason, .. } if reason.contains("Ld.xcspec")
    ));
}

/// Completed comparisons and "no Xcode" are memoized; an unreadable Xcode is read again, so a
/// fixed installation is picked up in the same process. Updating the Xcode in place (a new
/// `version.plist` modification time) is a new entry.
#[test]
fn only_completed_comparisons_are_memoized_and_an_update_in_place_is_a_new_key() {
    let td = tempfile::tempdir().unwrap();
    let memo: Memo = Default::default();
    let dd = fake_xcode(td.path(), Some("99A1"), &[]);
    let first = check_memoized(&memo, &dd, None);
    assert!(
        matches!(*first, ActiveXcodeSpecs::Unreadable { .. }),
        "{first:?}"
    );
    assert!(
        memo.lock().unwrap().is_empty(),
        "an unreadable result was memoized"
    );

    // The specifications appear (an interrupted install completes): read now, then memoized.
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "NO", "Clang")];
    fake_xcode(td.path(), Some("99A1"), &[(SWIFTBUILD_SET, set)]);
    let second = check_memoized(&memo, &dd, None);
    assert!(
        matches!(*second, ActiveXcodeSpecs::Compared { .. }),
        "{second:?}"
    );
    assert!(Arc::ptr_eq(&second, &check_memoized(&memo, &dd, None)));
    assert_eq!(memo.lock().unwrap().len(), 1);

    // Same build string, rewritten in place.
    let plist = td.path().join("Xcode.app/Contents/version.plist");
    let later =
        fs::metadata(&plist).unwrap().modified().unwrap() + std::time::Duration::from_secs(60);
    fs::File::options()
        .write(true)
        .open(&plist)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let third = check_memoized(&memo, &dd, None);
    assert!(!Arc::ptr_eq(&second, &third));
    assert_eq!(memo.lock().unwrap().len(), 2);

    // No `version.plist` outside an `.app`: no Xcode, nothing to key. One in an `.app` is
    // unreadable and read again next time.
    let clt = command_line_tools(td.path());
    assert_eq!(
        *check_memoized(&memo, &clt, None),
        ActiveXcodeSpecs::NoXcode
    );
    let plistless = fake_xcode(&td.path().join("plistless"), None, &[]);
    assert!(matches!(
        *check_memoized(&memo, &plistless, None),
        ActiveXcodeSpecs::Unreadable { .. }
    ));
    assert_eq!(memo.lock().unwrap().len(), 2);
}

/// Processes and threads that compare the same Xcode at once each write their own temporary
/// file and rename it into place: the entry is whole and no temporary file is left.
#[test]
fn concurrent_writers_leave_one_whole_cache_entry() {
    let td = tempfile::tempdir().unwrap();
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "YES", "Clang")];
    let dd = fake_xcode(td.path(), Some("99A1"), &[(SWIFTBUILD_SET, set)]);
    let cache = td.path().join("cache");
    let file = cache_file(&cache, &dd, "99A1", version_plist_mtime(&dd));
    let expected = check_xcode_at(&dd);
    assert!(matches!(expected, ActiveXcodeSpecs::Compared { .. }));

    const WRITERS: usize = 8;
    let barrier = std::sync::Barrier::new(WRITERS);
    let results: Vec<ActiveXcodeSpecs> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..WRITERS)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    load_or_compare(&dd, "99A1", Some(&file))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(results.iter().all(|r| *r == expected), "{results:?}");
    let on_disk: DiskSpecCacheEntry = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(verify_disk_cache_entry(&on_disk, "99A1"));
    assert_eq!(on_disk.comparison, expected);
    let names: Vec<String> = fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [file.file_name().unwrap().to_string_lossy().into_owned()],
        "temporary files left behind"
    );
}

fn empty_spec_texts() -> Vec<(PathBuf, String)> {
    TOOL_SPEC_FILES
        .iter()
        .map(|f| {
            let tool = f.trim_end_matches(".xcspec");
            let body = if super::super::xcspec::CORE_TOOL_SPEC_FILES.contains(f) {
                format!("( {{ Identifier = test.{tool}; Type = Compiler; Options = ( ); }} )")
            } else {
                "()".to_string()
            };
            (PathBuf::from(f), body)
        })
        .collect()
}

fn parse_specs_with_overrides(
    overrides: &[(&str, &str)],
) -> crate::product_spec::xcspec::ParsedToolSpecs {
    let mut specs = empty_spec_texts();
    for (file, body) in overrides {
        let idx = TOOL_SPEC_FILES
            .iter()
            .position(|f| f == file)
            .unwrap_or_else(|| panic!("unknown tool spec {file}"));
        specs[idx].1 = (*body).to_string();
    }
    parse_tool_specs(specs.iter().map(|(p, t)| (p.as_path(), t.as_str()))).unwrap()
}

fn parse_with_overrides(overrides: &[(&str, &str)]) -> Vec<ParsedToolOption> {
    parse_specs_with_overrides(overrides).options
}

fn as_block_rows(
    blocks: &[crate::product_spec::xcspec::ParsedSpecBlock],
) -> Vec<(&str, &str, &str, &str)> {
    blocks
        .iter()
        .map(|b| {
            (
                b.tool.as_str(),
                b.identifier.as_str(),
                b.domain.as_str(),
                b.header_hash.as_str(),
            )
        })
        .collect()
}

fn as_table_rows(opts: &[ParsedToolOption]) -> Vec<(&str, &str, &str, &str, &[&str])> {
    opts.iter()
        .map(|o| {
            (
                o.name.as_str(),
                o.default.as_str(),
                o.tool.as_str(),
                o.rule_hash.as_str(),
                &[][..],
            )
        })
        .collect()
}

/// Mutating only a `CommandLineFlag` (e.g. `--widget-background-color` ->
/// `--widget-background-color-name`), a `Condition`, or a `Values` command-line mapping with
/// identical option name, default and tool must be detected by `diff_tool_options` and turned
/// into `xcode-spec-drift` by eligibility, while cosmetic UI text edits and key reordering must
/// produce zero drift.
#[test]
fn rule_closure_hash_catches_flag_condition_and_values_drift_and_ignores_cosmetic_edits() {
    use crate::direct_macos::eligibility::spec_drift_inputs;
    use crate::direct_macos::eligibility::tests::target;

    let base_ac = r#"( {
        Identifier = com.apple.compilers.assetcatalog;
        Type = Compiler;
        Options = (
            {
                Name = ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME;
                Type = String;
                CommandLineFlag = "--widget-background-color";
                DisplayName = "Widget Background Color Name";
                Description = "The name of a color resource.";
                Category = "ASSETCATALOG_COMPILER_OPTIONS";
            },
            {
                Name = ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE;
                Type = Enumeration;
                DefaultValue = default;
                DisplayName = "Lightweight Asset Runtime Mode";
                Values = (
                    { Value = default; CommandLineArgs = ( ); DisplayName = "Default"; },
                    { Value = enabled; CommandLineArgs = ("--lightweight-asset-runtime-mode", "$(value)"); DisplayName = "Enabled"; },
                );
            },
        );
    } )"#;
    let base_ml = r#"( {
        Identifier = com.apple.compilers.metal-linker;
        Type = Compiler;
        Options = (
            {
                Name = MTLLINKER_INCLUDE_SOURCE;
                Type = String;
                CommandLineArgs = ( "-frecord-sources" );
                Condition = "$(MTL_ENABLE_DEBUG_INFO) == INCLUDE_SOURCE";
            },
        );
    } )"#;

    let base = parse_with_overrides(&[
        ("AssetCatalogCompiler.xcspec", base_ac),
        ("MetalLinker.xcspec", base_ml),
    ]);
    let base_table = as_table_rows(&base);

    // 1. Cosmetic UI metadata edits and dict key reordering produce identical hashes and 0 drift.
    let cosmetic_ac = r#"( {
        Identifier = com.apple.compilers.assetcatalog;
        Type = Compiler;
        Options = (
            {
                Description = "Rewritten help copy in Xcode 28.";
                Category = "RENAMED_CATEGORY";
                DisplayName = "Renamed Widget Background Label";
                Basic = YES;
                UIType = custom;
                DisplayValues = ( "A", "B" );
                CommandLineFlag = "--widget-background-color";
                Type = String;
                Name = ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME;
            },
            {
                Values = (
                    { DisplayName = "Renamed Default"; Value = default; CommandLineArgs = ( ); },
                    { DisplayName = "Renamed Enabled"; CommandLineArgs = ("--lightweight-asset-runtime-mode", "$(value)"); Value = enabled; },
                );
                DefaultValue = default;
                Type = Enumeration;
                Name = ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE;
                DisplayName = "Renamed Mode";
            },
        );
    } )"#;
    let cosmetic = parse_with_overrides(&[
        ("AssetCatalogCompiler.xcspec", cosmetic_ac),
        ("MetalLinker.xcspec", base_ml),
    ]);
    assert_eq!(
        diff_tool_options(&base_table, &cosmetic),
        Vec::new(),
        "cosmetic UI edits and key reordering must not trigger drift"
    );

    // 1b. Adding or mutating `AppearsAfter` MUST change `rule_hash` and trigger drift so
    // command-line flag ordering constraints are hash-certified.
    let appears_after_ac = base_ac.replace(
        "CommandLineFlag = \"--widget-background-color\";",
        "AppearsAfter = ASSETCATALOG_COMPILER_APPICON_NAME; CommandLineFlag = \"--widget-background-color\";",
    );
    let appears_after_live = parse_with_overrides(&[
        ("AssetCatalogCompiler.xcspec", &appears_after_ac),
        ("MetalLinker.xcspec", base_ml),
    ]);
    let appears_after_drift = diff_tool_options(&base_table, &appears_after_live);
    assert_eq!(appears_after_drift.len(), 1, "{appears_after_drift:?}");
    assert_eq!(
        appears_after_drift[0].name,
        "ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME"
    );
    assert!(matches!(
        &appears_after_drift[0].drift,
        OptionDrift::Changed {
            table_rule_hash,
            live_rule_hash,
            ..
        } if table_rule_hash != live_rule_hash
    ));

    // 2. Mutating ONLY CommandLineFlag (`--widget-background-color` -> `--widget-background-color-name`).
    let mutated_flag_ac = base_ac.replace(
        "\"--widget-background-color\"",
        "\"--widget-background-color-name\"",
    );
    let flag_live = parse_with_overrides(&[
        ("AssetCatalogCompiler.xcspec", &mutated_flag_ac),
        ("MetalLinker.xcspec", base_ml),
    ]);
    let flag_drift = diff_tool_options(&base_table, &flag_live);
    assert_eq!(flag_drift.len(), 1, "{flag_drift:?}");
    assert_eq!(
        flag_drift[0].name,
        "ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME"
    );
    assert_eq!(flag_drift[0].tool, "AssetCatalogCompiler");
    assert!(matches!(
        &flag_drift[0].drift,
        OptionDrift::Changed {
            table_default,
            live_default,
            table_tool,
            table_rule_hash,
            live_rule_hash,
        } if table_default.is_empty()
            && live_default.is_empty()
            && table_tool == "AssetCatalogCompiler"
            && table_rule_hash != live_rule_hash
    ));
    let flag_specs = ActiveXcodeSpecs::Compared {
        xcode_build: "28A1".into(),
        spec_sets: 1,
        options: flag_live.len(),
        drift: flag_drift,
        spec_block_drift: Vec::new(),
    };
    let widget_target = target(&[(
        "ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME",
        "WidgetBackground",
    )]);
    let set_inputs = spec_drift_inputs([&widget_target], &flag_specs);
    assert_eq!(set_inputs.len(), 1, "{set_inputs:?}");
    assert_eq!(set_inputs[0].category, "xcode-spec-drift");
    assert_eq!(set_inputs[0].target.as_deref(), Some("Demo"));
    assert!(
        set_inputs[0].item.contains("command-line mapping changed"),
        "{}",
        set_inputs[0].item
    );

    // 3. Mutating ONLY Condition on `MTLLINKER_INCLUDE_SOURCE`.
    let mutated_cond_ml = base_ml.replace("== INCLUDE_SOURCE", "== YES");
    let cond_live = parse_with_overrides(&[
        ("AssetCatalogCompiler.xcspec", base_ac),
        ("MetalLinker.xcspec", &mutated_cond_ml),
    ]);
    let cond_drift = diff_tool_options(&base_table, &cond_live);
    assert_eq!(cond_drift.len(), 1, "{cond_drift:?}");
    assert_eq!(cond_drift[0].name, "MTLLINKER_INCLUDE_SOURCE");
    assert!(matches!(
        &cond_drift[0].drift,
        OptionDrift::Changed {
            table_rule_hash,
            live_rule_hash,
            ..
        } if table_rule_hash != live_rule_hash
    ));
    let cond_specs = ActiveXcodeSpecs::Compared {
        xcode_build: "28A1".into(),
        spec_sets: 1,
        options: cond_live.len(),
        drift: cond_drift,
        spec_block_drift: Vec::new(),
    };
    let empty_target = target(&[]);
    let cond_inputs = spec_drift_inputs([&empty_target], &cond_specs);
    assert_eq!(cond_inputs.len(), 1, "{cond_inputs:?}");
    assert_eq!(cond_inputs[0].category, "xcode-spec-drift");
    assert_eq!(cond_inputs[0].target, None);

    // 4. Mutating ONLY a `Values` entry's `CommandLineArgs`.
    let mutated_val_ac = base_ac.replace(
        "\"--lightweight-asset-runtime-mode\"",
        "\"--lightweight-runtime-mode\"",
    );
    let val_live = parse_with_overrides(&[
        ("AssetCatalogCompiler.xcspec", &mutated_val_ac),
        ("MetalLinker.xcspec", base_ml),
    ]);
    let val_drift = diff_tool_options(&base_table, &val_live);
    assert_eq!(val_drift.len(), 1, "{val_drift:?}");
    assert_eq!(
        val_drift[0].name,
        "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE"
    );
    assert!(matches!(
        &val_drift[0].drift,
        OptionDrift::Changed {
            table_rule_hash,
            live_rule_hash,
            ..
        } if table_rule_hash != live_rule_hash
    ));
}

/// When an option name is declared by two specifications (e.g. `MTL_LANGUAGE_REVISION_optgen` in
/// `MetalCompiler.xcspec` and `MetalLinker.xcspec`), mutating the second specification's mapping
/// still changes `rule_hash` and triggers drift.
#[test]
fn shared_option_name_hashes_secondary_spec_definition_too() {
    let mc = r#"( {
        Identifier = com.apple.compilers.metal;
        Type = Compiler;
        Options = (
            {
                Name = MTL_LANGUAGE_REVISION_optgen;
                Type = Enumeration;
                DefaultValue = "$(MTL_LANGUAGE_REVISION)";
                CommandLineArgs = { Metal30 = ("-std=metal3.0"); };
            },
        );
    } )"#;
    let ml_a = r#"( {
        Identifier = com.apple.compilers.metal-linker;
        Type = Compiler;
        Options = (
            {
                Name = MTL_LANGUAGE_REVISION_optgen;
                Type = Enumeration;
                DefaultValue = "$(MTL_LANGUAGE_REVISION)";
                CommandLineArgs = { Metal30 = ("-std=metal3.0"); };
            },
        );
    } )"#;
    let ml_b = ml_a.replace("-std=metal3.0", "-std=metal3.0-alt");
    let a = parse_with_overrides(&[("MetalCompiler.xcspec", mc), ("MetalLinker.xcspec", ml_a)]);
    let b = parse_with_overrides(&[("MetalCompiler.xcspec", mc), ("MetalLinker.xcspec", &ml_b)]);
    let table_a = as_table_rows(&a);
    let drift = diff_tool_options(&table_a, &b);
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert_eq!(drift[0].name, "MTL_LANGUAGE_REVISION_optgen");
    assert!(matches!(
        &drift[0].drift,
        OptionDrift::Changed {
            table_rule_hash,
            live_rule_hash,
            ..
        } if table_rule_hash != live_rule_hash
    ));
}

/// SwiftBuild splits universal compiler/linker specs (`SWBUniversalPlatformPlugin`) and Apple
/// platform specs (`SWBApplePlatformPlugin`) across sibling plugins. `check_xcode_at`:
/// 1. discovers the standalone split set without `XCBSpecifications.ideplugin` or `XCBuild`,
/// 2. catches drift when a complete 7-of-7 split set diverges from `XCBSpecifications.ideplugin`,
/// 3. fails closed as `Unreadable` when a split set alongside `XCBSpecifications.ideplugin` is
///    incomplete (6 of 7 files), instead of silently dropping the remaining 6 split specs.
#[test]
fn check_xcode_at_discovers_split_swiftbuild_plugin_sets() {
    let td = tempfile::tempdir().unwrap();
    let contents = td.path().join("Xcode.app/Contents");
    let dd = contents.join("Developer");
    fs::create_dir_all(&dd).unwrap();
    fs::write(
        contents.join("version.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ProductBuildVersion</key><string>99A1</string></dict></plist>"#,
    )
    .unwrap();
    let universal = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/SWBUniversalPlatformPlugin.bundle/Contents/Frameworks/SWBUniversalPlatform.framework/Versions/A/Resources",
    );
    let apple = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/SWBApplePlatformPlugin.bundle/Contents/Frameworks/SWBApplePlatform.framework/Versions/A/Resources",
    );
    let swb_core = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/Frameworks/SWBCore.framework/Versions/A/Resources",
    );
    fs::create_dir_all(&universal).unwrap();
    fs::create_dir_all(&apple).unwrap();
    fs::create_dir_all(&swb_core).unwrap();
    for f in [
        "Swift.xcspec",
        "Clang.xcspec",
        "Ld.xcspec",
        "Libtool.xcspec",
    ] {
        let tool = f.trim_end_matches(".xcspec");
        fs::write(
            universal.join(f),
            format!("( {{ Identifier = test.{tool}; Type = Compiler; Options = ( ); }} )"),
        )
        .unwrap();
    }
    fs::write(
        apple.join("AssetCatalogCompiler.xcspec"),
        r#"( { Identifier = test.ac; Type = Compiler; Options = ( { Name = XCLOOM_SPLIT_APPLE_OPT; Type = String; DefaultValue = ""; CommandLineFlag = "--split-flag"; }, ); } )"#,
    )
    .unwrap();
    for f in ["MetalCompiler.xcspec", "MetalLinker.xcspec"] {
        let tool = f.trim_end_matches(".xcspec");
        fs::write(
            apple.join(f),
            format!("( {{ Identifier = test.{tool}; Type = Compiler; Options = ( ); }} )"),
        )
        .unwrap();
    }
    for f in [
        "watchOSShared.xcspec",
        "tvOSShared.xcspec",
        "xrOSShared.xcspec",
        "Embedded-Simulator.xcspec",
        "DarwinLibtool.xcspec",
        "CopyPNGFile.xcspec",
    ] {
        fs::write(apple.join(f), "()").unwrap();
    }
    for f in ["CoreBuildSystem.xcspec", "NativeBuildSystem.xcspec"] {
        fs::write(swb_core.join(f), "()").unwrap();
    }
    // 1. Standalone SwiftBuild split set (no XCBSpecifications.ideplugin, no XCBuild).
    let ActiveXcodeSpecs::Compared {
        spec_sets,
        options,
        drift,
        ..
    } = check_xcode_at(&dd)
    else {
        panic!("expected Compared, got {:?}", check_xcode_at(&dd));
    };
    assert_eq!((spec_sets, options), (1, 1));
    assert!(
        drift
            .iter()
            .any(|d| d.name == "XCLOOM_SPLIT_APPLE_OPT" && d.tool == "AssetCatalogCompiler"),
        "{drift:?}"
    );

    // 2. Complete 15-of-15 split set alongside a diverging `XCBSpecifications.ideplugin`: both
    //    sets are compared (`spec_sets == 2`) and the split set's unique drift is reported.
    let ideplugin = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/XCBSpecifications.ideplugin/Contents/Resources",
    );
    fs::create_dir_all(&ideplugin).unwrap();
    for f in TOOL_SPEC_FILES {
        let tool = f.trim_end_matches(".xcspec");
        if !super::super::xcspec::CORE_TOOL_SPEC_FILES.contains(f) {
            fs::write(ideplugin.join(f), "()").unwrap();
            continue;
        }
        let opts = if *f == "AssetCatalogCompiler.xcspec" {
            r#"{ Name = XCLOOM_IDEPLUGIN_OPT; Type = String; DefaultValue = ""; CommandLineFlag = "--ide-flag"; },"#
        } else {
            ""
        };
        fs::write(
            ideplugin.join(f),
            format!("( {{ Identifier = test.{tool}; Type = Compiler; Options = ( {opts} ); }} )"),
        )
        .unwrap();
    }
    let ActiveXcodeSpecs::Compared {
        spec_sets, drift, ..
    } = check_xcode_at(&dd)
    else {
        panic!(
            "expected Compared with 2 sets, got {:?}",
            check_xcode_at(&dd)
        );
    };
    assert_eq!(spec_sets, 2);
    assert!(
        drift.iter().any(|d| d.name == "XCLOOM_SPLIT_APPLE_OPT"),
        "split set drift must be reported alongside XCBSpecifications.ideplugin: {drift:?}"
    );
    assert!(
        drift.iter().any(|d| d.name == "XCLOOM_IDEPLUGIN_OPT"),
        "{drift:?}"
    );

    // 3. Partial 14-of-15 split set (missing a domain-extension or external-default spec) alongside
    //    a complete `XCBSpecifications.ideplugin`: must fail closed as `Unreadable` naming the
    //    missing spec rather than silently dropping the split files.
    fs::remove_file(swb_core.join("CoreBuildSystem.xcspec")).unwrap();
    assert!(
        matches!(
            check_xcode_at(&dd),
            ActiveXcodeSpecs::Unreadable { ref reason, .. }
                if reason.contains("incomplete split specification set")
                    && reason.contains("CoreBuildSystem.xcspec")
        ),
        "partial split set missing external-default spec must fail closed: {:?}",
        check_xcode_at(&dd)
    );
    fs::write(swb_core.join("CoreBuildSystem.xcspec"), "()").unwrap();
    fs::remove_file(apple.join("DarwinLibtool.xcspec")).unwrap();
    assert!(
        matches!(
            check_xcode_at(&dd),
            ActiveXcodeSpecs::Unreadable { ref reason, .. }
                if reason.contains("incomplete split specification set")
                    && reason.contains("DarwinLibtool.xcspec")
        ),
        "partial split set missing domain-extension spec must fail closed: {:?}",
        check_xcode_at(&dd)
    );
}

/// Transitive helper closure, enclosing spec-block `Identifier`, and spec-block command-line
/// template headers must catch all three drift classes:
/// 1. Flipping non-command-line helper `MTL_FAST_MATH` (`YES` -> `NO`) drifts `MTL_MATH_MODE`.
/// 2. Changing derived helper `MTL_LANGUAGE_REVISION_dialect_macosx` (`macos` -> `macos2`)
///    drifts `MTL_LANGUAGE_REVISION_optgen`.
/// 3. Removing `-static` from `Libtool.xcspec`'s block `CommandLine` triggers `SpecBlockDrift`
///    and eligibility `xcode-spec-drift`, while cosmetic block metadata edits produce zero drift.
/// 4. Moving an option verbatim between spec blocks (e.g. `.analyzer` -> `.compiler`) flips its
///    `rule_hash`.
#[test]
fn rule_closure_catches_helper_defaults_block_templates_and_block_moves() {
    use crate::direct_macos::eligibility::spec_drift_inputs;
    use crate::direct_macos::eligibility::tests::target;

    let base_metal = r#"( {
        Identifier = com.apple.compilers.metal;
        Type = Compiler;
        CommandLine = "metal -c [options] [inputs]";
        Options = (
            { Name = MTL_FAST_MATH; Type = Boolean; DefaultValue = YES; },
            { Name = MTL_MATH_MODE_derived_NO; Type = String; DefaultValue = SAFE; },
            {
                Name = MTL_MATH_MODE;
                Type = Enumeration;
                DefaultValue = "$(MTL_MATH_MODE_derived_$(MTL_FAST_MATH):default=FAST)";
                CommandLineArgs = { FAST = ("-fmetal-math-mode=fast"); SAFE = ("-fmetal-math-mode=safe"); };
            },
            { Name = MTL_LANGUAGE_REVISION; Type = Enumeration; DefaultValue = UseDeploymentTarget; },
            { Name = MTL_LANGUAGE_REVISION_dialect; Type = String; DefaultValue = "$(MTL_LANGUAGE_REVISION_dialect_$(PLATFORM_NAME):default=ios)"; },
            { Name = MTL_LANGUAGE_REVISION_dialect_macosx; Type = String; DefaultValue = macos; },
            {
                Name = MTL_LANGUAGE_REVISION_optgen;
                Type = Enumeration;
                DefaultValue = "$(MTL_LANGUAGE_REVISION)";
                CommandLineArgs = { Metal24 = ("-std=$(MTL_LANGUAGE_REVISION_dialect)-metal2.4"); };
            },
        );
    } )"#;
    let base_libtool = r#"( {
        Identifier = com.apple.pbx.linkers.libtool;
        Type = Linker;
        Name = "Libtool";
        Description = "Create static library";
        ExecDescription = "Libtool $(OutputFile:file)";
        ProgressDescription = "Creating static library";
        RuleName = "Libtool $(OutputPath)";
        CommandLine = "$(LIBTOOL) -static [options] [special-args] -o $(OutputPath)";
        Options = (
            {
                Name = ALL_OTHER_LIBTOOLFLAGS;
                Type = StringList;
                DefaultValue = "";
                CommandLinePrefixFlag = "";
            },
        );
    } )"#;
    let base_clang = r#"(
        {
            Identifier = com.apple.compilers.llvm.clang.1_0;
            Type = Compiler;
            ExecPath = clang;
            Options = ( );
        },
        {
            Identifier = com.apple.compilers.llvm.clang.1_0.analyzer;
            Type = Compiler;
            ExecPath = clang;
            Options = (
                {
                    Name = XCLOOM_BLOCK_MOVE_OPT;
                    Type = Boolean;
                    DefaultValue = NO;
                    CommandLineArgs = { YES = ("-fcheck"); NO = (); };
                },
            );
        },
    )"#;

    let base = parse_specs_with_overrides(&[
        ("MetalCompiler.xcspec", base_metal),
        ("Libtool.xcspec", base_libtool),
        ("Clang.xcspec", base_clang),
    ]);
    let base_opt_rows = as_table_rows(&base.options);
    let base_block_rows = as_block_rows(&base.blocks);

    // 1. Flipping `MTL_FAST_MATH` default `YES` -> `NO` drifts `MTL_MATH_MODE`.
    let flipped_fast_math = base_metal.replace(
        "Name = MTL_FAST_MATH; Type = Boolean; DefaultValue = YES;",
        "Name = MTL_FAST_MATH; Type = Boolean; DefaultValue = NO;",
    );
    let live_fm = parse_specs_with_overrides(&[
        ("MetalCompiler.xcspec", &flipped_fast_math),
        ("Libtool.xcspec", base_libtool),
        ("Clang.xcspec", base_clang),
    ]);
    let fm_drift = diff_tool_options(&base_opt_rows, &live_fm.options);
    assert_eq!(fm_drift.len(), 1, "{fm_drift:?}");
    assert_eq!(fm_drift[0].name, "MTL_MATH_MODE");
    let fm_specs = ActiveXcodeSpecs::Compared {
        xcode_build: "28A1".into(),
        spec_sets: 1,
        options: live_fm.options.len(),
        drift: fm_drift,
        spec_block_drift: Vec::new(),
    };
    let fm_inputs = spec_drift_inputs([&target(&[])], &fm_specs);
    assert_eq!(fm_inputs.len(), 1, "{fm_inputs:?}");
    assert_eq!(fm_inputs[0].category, "xcode-spec-drift");
    assert!(fm_inputs[0].item.contains("MTL_MATH_MODE"), "{fm_inputs:?}");

    // 2. Changing `MTL_LANGUAGE_REVISION_dialect_macosx` `macos` -> `macos2` drifts
    //    `MTL_LANGUAGE_REVISION_optgen` via transitive prefix closure.
    let changed_dialect = base_metal.replace(
        "Name = MTL_LANGUAGE_REVISION_dialect_macosx; Type = String; DefaultValue = macos;",
        "Name = MTL_LANGUAGE_REVISION_dialect_macosx; Type = String; DefaultValue = macos2;",
    );
    let live_dial = parse_specs_with_overrides(&[
        ("MetalCompiler.xcspec", &changed_dialect),
        ("Libtool.xcspec", base_libtool),
        ("Clang.xcspec", base_clang),
    ]);
    let dial_drift = diff_tool_options(&base_opt_rows, &live_dial.options);
    assert_eq!(dial_drift.len(), 1, "{dial_drift:?}");
    assert_eq!(dial_drift[0].name, "MTL_LANGUAGE_REVISION_optgen");

    // 3. Cosmetic edits on `Libtool.xcspec`'s block header produce zero spec_block_drift, while
    //    removing `-static` from `CommandLine` produces `SpecBlockDrift::Changed` and
    //    `xcode-spec-drift`.
    let cosmetic_libtool = base_libtool
        .replace(
            "Create static library",
            "Updated static library description",
        )
        .replace("Creating static library", "Building static archive")
        .replace("Libtool $(OutputPath)", "RunLibtool $(OutputPath)");
    let live_cosmetic = parse_specs_with_overrides(&[
        ("MetalCompiler.xcspec", base_metal),
        ("Libtool.xcspec", &cosmetic_libtool),
        ("Clang.xcspec", base_clang),
    ]);
    assert_eq!(
        diff_spec_blocks(&base_block_rows, &live_cosmetic.blocks),
        Vec::new(),
        "cosmetic block metadata edits must not trigger spec_block_drift"
    );

    let no_static_libtool = base_libtool.replace("$(LIBTOOL) -static ", "$(LIBTOOL) ");
    let live_libtool = parse_specs_with_overrides(&[
        ("MetalCompiler.xcspec", base_metal),
        ("Libtool.xcspec", &no_static_libtool),
        ("Clang.xcspec", base_clang),
    ]);
    let blk_drift = diff_spec_blocks(&base_block_rows, &live_libtool.blocks);
    assert_eq!(blk_drift.len(), 1, "{blk_drift:?}");
    assert_eq!(blk_drift[0].tool, "Libtool");
    assert_eq!(blk_drift[0].identifier, "com.apple.pbx.linkers.libtool");
    assert!(matches!(blk_drift[0].drift, BlockDrift::Changed { .. }));
    let blk_specs = ActiveXcodeSpecs::Compared {
        xcode_build: "28A1".into(),
        spec_sets: 1,
        options: live_libtool.options.len(),
        drift: Vec::new(),
        spec_block_drift: blk_drift,
    };
    let blk_inputs = spec_drift_inputs([&target(&[])], &blk_specs);
    assert_eq!(blk_inputs.len(), 1, "{blk_inputs:?}");
    assert_eq!(blk_inputs[0].category, "xcode-spec-drift");
    assert_eq!(blk_inputs[0].target, None);
    assert!(
        blk_inputs[0]
            .item
            .contains("Libtool (com.apple.pbx.linkers.libtool): specification template changed"),
        "{}",
        blk_inputs[0].item
    );

    // 4. Moving an option verbatim from `.analyzer` to the main Clang block flips `rule_hash`.
    let moved_clang = r#"(
        {
            Identifier = com.apple.compilers.llvm.clang.1_0;
            Type = Compiler;
            ExecPath = clang;
            Options = (
                {
                    Name = XCLOOM_BLOCK_MOVE_OPT;
                    Type = Boolean;
                    DefaultValue = NO;
                    CommandLineArgs = { YES = ("-fcheck"); NO = (); };
                },
            );
        },
        {
            Identifier = com.apple.compilers.llvm.clang.1_0.analyzer;
            Type = Compiler;
            ExecPath = clang;
            Options = ( );
        },
    )"#;
    let live_moved = parse_specs_with_overrides(&[
        ("MetalCompiler.xcspec", base_metal),
        ("Libtool.xcspec", base_libtool),
        ("Clang.xcspec", moved_clang),
    ]);
    let move_drift = diff_tool_options(&base_opt_rows, &live_moved.options);
    assert_eq!(move_drift.len(), 1, "{move_drift:?}");
    assert_eq!(move_drift[0].name, "XCLOOM_BLOCK_MOVE_OPT");
    assert!(matches!(
        &move_drift[0].drift,
        OptionDrift::Changed {
            table_rule_hash,
            live_rule_hash,
            ..
        } if table_rule_hash != live_rule_hash
    ));
}

/// An older on-disk cache JSON written before `table_rule_hash`/`live_rule_hash` or
/// `spec_block_drift` existed fails deserialization cleanly and triggers a fresh comparison.
#[test]
fn stale_cache_schema_without_rule_hashes_triggers_fresh_compare() {
    let td = tempfile::tempdir().unwrap();
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "YES", "Clang")];
    let dd = fake_xcode(td.path(), Some("99A1"), &[(SWIFTBUILD_SET, set)]);
    let cache = td.path().join("cache");
    let mtime = version_plist_mtime(&dd);
    let file = cache_file(&cache, &dd, "99A1", mtime);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(
        &file,
        br#"{"status":"compared","xcode_build":"99A1","spec_sets":1,"options":1,"drift":[{"name":"CLANG_ENABLE_MODULES","tool":"Clang","drift":{"kind":"changed","table_default":"NO","live_default":"YES","table_tool":"Clang"}}]}"#,
    )
    .unwrap();
    let got = load_or_compare(&dd, "99A1", Some(&file));
    assert_eq!(got, check_xcode_at(&dd));
}

/// Verify `TestAssumeMatched` semantics without tautology:
/// - `bypass_for_flag(false)` produces `None`, `bypass_for_flag(true)` produces
///   `TestAssumeMatched` (never `NoXcode`);
/// - `check_active_xcode` under the test bypass returns `TestAssumeMatched` without touching the
///   disk cache even when pointed at a real fake Xcode;
/// - `test_specs::install(NoXcode)` overrides the thread to `NoXcode` and restores
///   `TestAssumeMatched` when dropped.
#[test]
fn test_specs_bypass_returns_dedicated_test_variant_without_touching_cache() {
    assert!(test_specs::bypass_for_flag(false).is_none());
    let enabled = test_specs::bypass_for_flag(true).expect("bypass enabled");
    assert_eq!(*enabled, ActiveXcodeSpecs::TestAssumeMatched);
    assert_ne!(*enabled, ActiveXcodeSpecs::NoXcode);

    let td = tempfile::tempdir().unwrap();
    let set: &[(&str, &str, &str)] = &[("CLANG_ENABLE_MODULES", "YES", "Clang")];
    let dd = fake_xcode(td.path(), Some("99A1"), &[(SWIFTBUILD_SET, set)]);
    let cache = td.path().join("cache");

    test_specs::assume_matched();
    let got = check_active_xcode(Some(&dd), Some(&cache));
    assert_eq!(*got, ActiveXcodeSpecs::TestAssumeMatched);
    assert!(
        !cache.exists(),
        "TestAssumeMatched bypass must not write to the on-disk cache"
    );

    {
        let _guard = test_specs::install(ActiveXcodeSpecs::NoXcode);
        assert_eq!(
            *check_active_xcode(Some(&dd), Some(&cache)),
            ActiveXcodeSpecs::NoXcode
        );
    }
    assert_eq!(
        *check_active_xcode(Some(&dd), Some(&cache)),
        ActiveXcodeSpecs::TestAssumeMatched
    );
}

/// Real-Xcode mutation parity: copy the active Xcode's actual 7 `.xcspec` files into a temporary
/// fake Xcode and verify `check_xcode_at` + `eligibility::spec_drift_inputs` catch:
/// 1. Flipping `MTL_FAST_MATH` default `YES` -> `NO` in real `MetalCompiler.xcspec`;
/// 2. Changing `MTL_LANGUAGE_REVISION_dialect_macosx` `macos` -> `macos2` in real
///    `MetalCompiler.xcspec`;
/// 3. Removing `-static` from `Libtool.xcspec`'s `CommandLine`.
#[test]
fn real_xcode_spec_mutations_fail_closed_end_to_end() {
    use crate::direct_macos::eligibility::spec_drift_inputs;
    use crate::direct_macos::eligibility::tests::target;

    let Some(real_dd) = crate::spm_graph::resolve_effective_developer_dir_fast(None) else {
        return;
    };
    let Ok(real_build) = xcode_build_version(&real_dd) else {
        return;
    };
    if real_build != TOOL_OPTIONS_XCODE_BUILD {
        return;
    }
    let Ok(real_sets) = spec_sets(&real_dd, false) else {
        return;
    };
    let Some(real_set) = real_sets.first() else {
        return;
    };

    let make_copy = |root: &Path| -> (PathBuf, PathBuf) {
        let contents = root.join("Xcode.app/Contents");
        let dd = contents.join("Developer");
        let dir = contents.join("SharedFrameworks").join(SWIFTBUILD_SET);
        fs::create_dir_all(&dd).unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::copy(
            real_dd.parent().unwrap().join("version.plist"),
            contents.join("version.plist"),
        )
        .unwrap();
        for (want, src_opt) in TOOL_SPEC_FILES.iter().zip(real_set.iter()) {
            if let Some(src) = src_opt {
                fs::copy(src, dir.join(want)).unwrap();
            }
        }
        (dd, dir)
    };

    let td = tempfile::tempdir().unwrap();

    // Baseline copy: 0 option drift and 0 block drift.
    let (dd, dir) = make_copy(&td.path().join("base"));
    let ActiveXcodeSpecs::Compared {
        drift,
        spec_block_drift,
        ..
    } = check_xcode_at(&dd)
    else {
        panic!("expected Compared on baseline real copy");
    };
    assert!(drift.is_empty(), "{drift:?}");
    assert!(spec_block_drift.is_empty(), "{spec_block_drift:?}");

    // 1. Flip `MTL_FAST_MATH` DefaultValue `YES` -> `NO` in real `MetalCompiler.xcspec`.
    let orig_metal = fs::read_to_string(dir.join("MetalCompiler.xcspec")).unwrap();
    let needle_fm =
        "Name = \"MTL_FAST_MATH\";\n                Type = Bool;\n                DefaultValue = YES;";
    let alt_fm = orig_metal.replacen(
        needle_fm,
        "Name = \"MTL_FAST_MATH\";\n                Type = Bool;\n                DefaultValue = NO;",
        1,
    );
    assert_ne!(
        alt_fm, orig_metal,
        "real MetalCompiler.xcspec did not contain expected MTL_FAST_MATH block"
    );
    fs::write(dir.join("MetalCompiler.xcspec"), &alt_fm).unwrap();
    let fm_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = fm_specs else {
        panic!("expected Compared, got {fm_specs:?}");
    };
    assert!(
        drift.iter().any(|d| d.name == "MTL_MATH_MODE")
            && drift.iter().any(|d| d.name == "MTL_MATH_FP32_FUNCTIONS"),
        "flipping MTL_FAST_MATH must drift MTL_MATH_MODE and MTL_MATH_FP32_FUNCTIONS: {drift:?}"
    );
    assert!(
        !spec_drift_inputs([&target(&[])], &fm_specs).is_empty(),
        "MTL_FAST_MATH drift must fail closed in eligibility"
    );

    // 2. Change `MTL_LANGUAGE_REVISION_dialect_macosx` `macos` -> `macos2`.
    let needle_dial = "Name = \"MTL_LANGUAGE_REVISION_dialect_macosx\";\n                Type = String;\n                DefaultValue = \"macos\";";
    let alt_dial = orig_metal.replacen(
        needle_dial,
        "Name = \"MTL_LANGUAGE_REVISION_dialect_macosx\";\n                Type = String;\n                DefaultValue = \"macos2\";",
        1,
    );
    assert_ne!(
        alt_dial, orig_metal,
        "real MetalCompiler.xcspec did not contain expected MTL_LANGUAGE_REVISION_dialect_macosx block"
    );
    fs::write(dir.join("MetalCompiler.xcspec"), &alt_dial).unwrap();
    let dial_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = dial_specs else {
        panic!("expected Compared, got {dial_specs:?}");
    };
    assert!(
        drift.iter().any(|d| d.name == "MTL_LANGUAGE_REVISION_optgen"),
        "mutating MTL_LANGUAGE_REVISION_dialect_macosx must drift MTL_LANGUAGE_REVISION_optgen: {drift:?}"
    );
    assert!(
        !spec_drift_inputs([&target(&[])], &dial_specs).is_empty(),
        "MTL_LANGUAGE_REVISION_dialect_macosx drift must fail closed in eligibility"
    );
    fs::write(dir.join("MetalCompiler.xcspec"), &orig_metal).unwrap();

    // 3. Remove `-static` from real `Libtool.xcspec`'s `CommandLine`.
    let orig_libtool = fs::read_to_string(dir.join("Libtool.xcspec")).unwrap();
    let alt_libtool = orig_libtool.replacen("$(LIBTOOL) -static ", "$(LIBTOOL) ", 1);
    assert_ne!(
        alt_libtool, orig_libtool,
        "real Libtool.xcspec did not contain expected `$(LIBTOOL) -static `"
    );
    fs::write(dir.join("Libtool.xcspec"), &alt_libtool).unwrap();
    let lib_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared {
        ref spec_block_drift,
        ..
    } = lib_specs
    else {
        panic!("expected Compared, got {lib_specs:?}");
    };
    assert!(
        spec_block_drift.iter().any(|b| {
            b.tool == "Libtool"
                && b.identifier == "com.apple.pbx.linkers.libtool"
                && matches!(b.drift, BlockDrift::Changed { .. })
        }),
        "removing -static from Libtool.xcspec must trigger spec_block_drift: {spec_block_drift:?}"
    );
    let lib_inputs = spec_drift_inputs([&target(&[])], &lib_specs);
    assert!(
        lib_inputs.iter().any(|u| u.category == "xcode-spec-drift"
            && u.item.contains("com.apple.pbx.linkers.libtool")),
        "Libtool template drift must emit xcode-spec-drift: {lib_inputs:?}"
    );
    fs::write(dir.join("Libtool.xcspec"), &orig_libtool).unwrap();

    // 4. Domain-extension spec mutation: flip `LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS` default `NO` ->
    //    `YES` in real `DarwinLibtool.xcspec` (detected in `drift`, skipped by eligibility as
    //    `NoProductEffect`), mutate `DarwinLibtool.xcspec`'s block header `BasedOn` (fails closed
    //    in eligibility), and change `--complication` in `watchOSShared.xcspec`.
    let orig_darwin_libtool = fs::read_to_string(dir.join("DarwinLibtool.xcspec")).unwrap();
    let alt_darwin_libtool =
        orig_darwin_libtool.replacen("DefaultValue = NO;", "DefaultValue = YES;", 1);
    assert_ne!(alt_darwin_libtool, orig_darwin_libtool);
    fs::write(dir.join("DarwinLibtool.xcspec"), &alt_darwin_libtool).unwrap();
    let dl_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = dl_specs else {
        panic!("expected Compared, got {dl_specs:?}");
    };
    assert!(
        drift
            .iter()
            .any(|d| d.name == "LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS" && d.tool == "Libtool"),
        "mutating DarwinLibtool.xcspec must drift LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS: {drift:?}"
    );
    assert!(
        spec_drift_inputs([&target(&[])], &dl_specs).is_empty(),
        "NoProductEffect LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS drift must not trigger false fallback"
    );
    let alt_dl_block = orig_darwin_libtool.replacen(
        "BasedOn = \"default:com.apple.pbx.linkers.libtool\";",
        "BasedOn = \"default:com.apple.pbx.linkers.libtool.v2\";",
        1,
    );
    assert_ne!(alt_dl_block, orig_darwin_libtool);
    fs::write(dir.join("DarwinLibtool.xcspec"), &alt_dl_block).unwrap();
    let dl_block_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared {
        ref spec_block_drift,
        ..
    } = dl_block_specs
    else {
        panic!("expected Compared, got {dl_block_specs:?}");
    };
    assert!(
        spec_block_drift.iter().any(|b| b.tool == "Libtool"
            && b.identifier == "com.apple.pbx.linkers.libtool"
            && b.domain == "darwin"),
        "mutating DarwinLibtool.xcspec block header must drift darwin libtool block: {spec_block_drift:?}"
    );
    assert!(
        !spec_drift_inputs([&target(&[])], &dl_block_specs).is_empty(),
        "DarwinLibtool block-header drift must fail closed in eligibility"
    );
    fs::write(dir.join("DarwinLibtool.xcspec"), &orig_darwin_libtool).unwrap();

    let orig_watch = fs::read_to_string(dir.join("watchOSShared.xcspec")).unwrap();
    let alt_watch = orig_watch.replacen("\"--complication\"", "\"--watch-complication\"", 1);
    assert_ne!(alt_watch, orig_watch);
    fs::write(dir.join("watchOSShared.xcspec"), &alt_watch).unwrap();
    let watch_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = watch_specs else {
        panic!("expected Compared, got {watch_specs:?}");
    };
    assert!(
        drift
            .iter()
            .any(|d| d.name == "ASSETCATALOG_COMPILER_COMPLICATION_NAME"
                && d.tool == "AssetCatalogCompiler"),
        "mutating watchOSShared.xcspec must drift ASSETCATALOG_COMPILER_COMPLICATION_NAME: {drift:?}"
    );
    assert!(
        !spec_drift_inputs([&target(&[])], &watch_specs).is_empty(),
        "watchOSShared drift must fail closed in eligibility"
    );
    fs::write(dir.join("watchOSShared.xcspec"), &orig_watch).unwrap();

    // 5. Domain-extension `Embedded-Simulator.xcspec`: mutate BOTH Linker option
    //    `LD_ENTITLEMENTS_SECTION` and BuildSystem property override `GCC_ENABLE_EXCEPTIONS`.
    let orig_emb = fs::read_to_string(dir.join("Embedded-Simulator.xcspec")).unwrap();
    let alt_emb_prop = orig_emb.replacen("DefaultValue = YES;", "DefaultValue = NO;", 1);
    assert_ne!(alt_emb_prop, orig_emb);
    fs::write(dir.join("Embedded-Simulator.xcspec"), &alt_emb_prop).unwrap();
    let emb_prop_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = emb_prop_specs else {
        panic!("expected Compared, got {emb_prop_specs:?}");
    };
    assert!(
        drift.iter().any(|d| d.name == "GCC_ENABLE_EXCEPTIONS"),
        "mutating Embedded-Simulator BuildSystem GCC_ENABLE_EXCEPTIONS must drift GCC_ENABLE_EXCEPTIONS: {drift:?}"
    );
    assert!(!spec_drift_inputs([&target(&[])], &emb_prop_specs).is_empty());

    let alt_emb_ld = orig_emb.replacen("\"__entitlements\"", "\"__entitlements_v2\"", 1);
    assert_ne!(alt_emb_ld, orig_emb);
    fs::write(dir.join("Embedded-Simulator.xcspec"), &alt_emb_ld).unwrap();
    let emb_ld_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = emb_ld_specs else {
        panic!("expected Compared, got {emb_ld_specs:?}");
    };
    assert!(
        drift
            .iter()
            .any(|d| d.name == "LD_ENTITLEMENTS_SECTION" && d.tool == "Ld"),
        "mutating Embedded-Simulator LD_ENTITLEMENTS_SECTION must drift it: {drift:?}"
    );
    assert!(!spec_drift_inputs([&target(&[])], &emb_ld_specs).is_empty());
    fs::write(dir.join("Embedded-Simulator.xcspec"), &orig_emb).unwrap();

    // 6. External-default spec mutations in all three specs (`CopyPNGFile.xcspec`,
    //    `CoreBuildSystem.xcspec`, `NativeBuildSystem.xcspec`): semantic default flips fail closed
    //    while cosmetic UI copy edits produce zero drift.
    let orig_png = fs::read_to_string(dir.join("CopyPNGFile.xcspec")).unwrap();
    let cosmetic_png = orig_png.replacen(
        "DisplayName = \"Compress PNG Files\";",
        "DisplayName = \"Compress PNG Assets\";",
        1,
    );
    assert_ne!(cosmetic_png, orig_png);
    fs::write(dir.join("CopyPNGFile.xcspec"), &cosmetic_png).unwrap();
    let ActiveXcodeSpecs::Compared { ref drift, .. } = check_xcode_at(&dd) else {
        panic!("expected Compared on cosmetic CopyPNGFile edit");
    };
    assert!(
        drift.is_empty(),
        "cosmetic CopyPNGFile edit must produce zero drift: {drift:?}"
    );
    let alt_png = orig_png.replacen("DefaultValue = YES;", "DefaultValue = NO;", 1);
    assert_ne!(alt_png, orig_png);
    fs::write(dir.join("CopyPNGFile.xcspec"), &alt_png).unwrap();
    let png_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = png_specs else {
        panic!("expected Compared, got {png_specs:?}");
    };
    assert!(
        drift
            .iter()
            .any(|d| d.name == "ASSETCATALOG_COMPILER_COMPRESS_PNGS"),
        "flipping COMPRESS_PNG_FILES in CopyPNGFile.xcspec must drift ASSETCATALOG_COMPILER_COMPRESS_PNGS: {drift:?}"
    );
    assert!(!spec_drift_inputs([&target(&[])], &png_specs).is_empty());
    fs::write(dir.join("CopyPNGFile.xcspec"), &orig_png).unwrap();

    let orig_core = fs::read_to_string(dir.join("CoreBuildSystem.xcspec")).unwrap();
    let needle_odr = "Name = ENABLE_ON_DEMAND_RESOURCES;\n                Type = Boolean;\n                DefaultValue = NO;";
    let alt_core = orig_core.replacen(
        needle_odr,
        "Name = ENABLE_ON_DEMAND_RESOURCES;\n                Type = Boolean;\n                DefaultValue = YES;",
        1,
    );
    assert_ne!(
        alt_core, orig_core,
        "real CoreBuildSystem.xcspec did not contain expected ENABLE_ON_DEMAND_RESOURCES block"
    );
    fs::write(dir.join("CoreBuildSystem.xcspec"), &alt_core).unwrap();
    let core_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = core_specs else {
        panic!("expected Compared, got {core_specs:?}");
    };
    assert!(
        drift
            .iter()
            .any(|d| d.name == "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES"),
        "flipping ENABLE_ON_DEMAND_RESOURCES in CoreBuildSystem.xcspec must drift ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES: {drift:?}"
    );
    assert!(!spec_drift_inputs([&target(&[])], &core_specs).is_empty());
    fs::write(dir.join("CoreBuildSystem.xcspec"), &orig_core).unwrap();

    let orig_native = fs::read_to_string(dir.join("NativeBuildSystem.xcspec")).unwrap();
    let needle_dbg = "                DefaultValue = \"dwarf\";\n                ConditionFlavors = ( \"sdk\" );";
    let alt_native = orig_native.replacen(
        needle_dbg,
        "                DefaultValue = \"dwarf-with-dsym\";\n                ConditionFlavors = ( \"sdk\" );",
        1,
    );
    assert_ne!(
        alt_native, orig_native,
        "real NativeBuildSystem.xcspec did not contain expected DEBUG_INFORMATION_FORMAT block"
    );
    fs::write(dir.join("NativeBuildSystem.xcspec"), &alt_native).unwrap();
    let native_specs = check_xcode_at(&dd);
    let ActiveXcodeSpecs::Compared { ref drift, .. } = native_specs else {
        panic!("expected Compared, got {native_specs:?}");
    };
    assert!(
        drift.iter().any(|d| d.name == "GCC_DEBUG_INFORMATION_FORMAT")
            && drift
                .iter()
                .any(|d| d.name == "SWIFT_DEBUG_INFORMATION_FORMAT"),
        "mutating DEBUG_INFORMATION_FORMAT in NativeBuildSystem.xcspec must drift GCC/SWIFT_DEBUG_INFORMATION_FORMAT: {drift:?}"
    );
    assert!(!spec_drift_inputs([&target(&[])], &native_specs).is_empty());
    fs::write(dir.join("NativeBuildSystem.xcspec"), &orig_native).unwrap();
}

/// Two spec blocks sharing an `Identifier` across distinct `_Domain`s must stay keyed separately
/// so a `CommandLine` mutation on the first block is not silently overwritten by the second, and
/// two blocks sharing `(tool, Identifier, _Domain)` must fail closed as `Err` / `Unreadable`.
#[test]
fn duplicate_spec_block_identifiers_key_by_domain_and_reject_same_domain_collisions() {
    use crate::direct_macos::eligibility::spec_drift_inputs;
    use crate::direct_macos::eligibility::tests::target;

    let multi_domain_base = r#"(
        {
            Identifier = com.apple.pbx.linkers.libtool;
            Type = Linker;
            _Domain = iphoneos;
            CommandLine = "$(LIBTOOL) -static -o $(OutputPath) [options]";
            Options = ( );
        },
        {
            Identifier = com.apple.pbx.linkers.libtool;
            Type = Linker;
            _Domain = macosx;
            CommandLine = "$(LIBTOOL) -static -o $(OutputPath) [options]";
            Options = ( );
        },
    )"#;
    let multi_domain_mutated = multi_domain_base.replacen("$(LIBTOOL) -static ", "$(LIBTOOL) ", 1);

    let base = parse_specs_with_overrides(&[("Libtool.xcspec", multi_domain_base)]);
    let mutated = parse_specs_with_overrides(&[("Libtool.xcspec", &multi_domain_mutated)]);
    let libtool_blocks: Vec<_> = base.blocks.iter().filter(|b| b.tool == "Libtool").collect();
    assert_eq!(libtool_blocks.len(), 2, "{libtool_blocks:?}");

    let base_rows = as_block_rows(&base.blocks);
    let blk_drift = diff_spec_blocks(&base_rows, &mutated.blocks);
    assert_eq!(blk_drift.len(), 1, "{blk_drift:?}");
    assert_eq!(blk_drift[0].tool, "Libtool");
    assert_eq!(blk_drift[0].identifier, "com.apple.pbx.linkers.libtool");
    assert_eq!(blk_drift[0].domain, "iphoneos");
    assert!(matches!(blk_drift[0].drift, BlockDrift::Changed { .. }));

    let specs = ActiveXcodeSpecs::Compared {
        xcode_build: "28A1".into(),
        spec_sets: 1,
        options: mutated.options.len(),
        drift: Vec::new(),
        spec_block_drift: blk_drift,
    };
    let inputs = spec_drift_inputs([&target(&[])], &specs);
    assert_eq!(inputs.len(), 1, "{inputs:?}");
    assert!(
        inputs[0].item.contains(
            "Libtool (com.apple.pbx.linkers.libtool, domain `iphoneos`): specification template changed"
        ),
        "{}",
        inputs[0].item
    );

    // Same `(tool, Identifier, _Domain)` must fail closed both in `parse_tool_specs` and in
    // `check_xcode_at` (`ActiveXcodeSpecs::Unreadable`).
    let same_domain_dup = r#"(
        {
            Identifier = com.apple.pbx.linkers.libtool;
            Type = Linker;
            _Domain = darwin;
            CommandLine = "$(LIBTOOL) -static -o $(OutputPath) [options]";
            Options = ( );
        },
        {
            Identifier = com.apple.pbx.linkers.libtool;
            Type = Linker;
            _Domain = darwin;
            CommandLine = "$(LIBTOOL) -o $(OutputPath) [options]";
            Options = ( );
        },
    )"#;
    let mut specs_texts = empty_spec_texts();
    let libtool_idx = TOOL_SPEC_FILES
        .iter()
        .position(|f| *f == "Libtool.xcspec")
        .unwrap();
    specs_texts[libtool_idx].1 = same_domain_dup.to_string();
    let err = parse_tool_specs(specs_texts.iter().map(|(p, t)| (p.as_path(), t.as_str())))
        .expect_err("duplicate (tool, identifier, domain) must fail");
    assert!(
        err.to_string().contains("duplicate specification block"),
        "{err:#}"
    );

    let td = tempfile::tempdir().unwrap();
    let dd = fake_xcode(
        td.path(),
        Some("99A1"),
        &[(SWIFTBUILD_SET, &[("CLANG_ENABLE_MODULES", "YES", "Clang")])],
    );
    let dir = dd
        .parent()
        .unwrap()
        .join("SharedFrameworks")
        .join(SWIFTBUILD_SET);
    fs::write(dir.join("Libtool.xcspec"), same_domain_dup).unwrap();
    match check_xcode_at(&dd) {
        ActiveXcodeSpecs::Unreadable { reason, .. } => {
            assert!(reason.contains("duplicate specification block"), "{reason}");
        }
        other => panic!("expected Unreadable for duplicate block collision, got {other:?}"),
    }
}

/// `active_rules_map` is keyed by normalized `developer_dir` + `version.plist` mtime and clears
/// any cached entry when a `developer_dir` becomes `Unreadable` / `NoXcode`, so switching Xcode
/// in a long-lived process never leaks stale rules from another Xcode.
#[test]
fn active_rules_map_scopes_by_developer_dir_and_clears_on_unreadable() {
    let td = tempfile::tempdir().unwrap();
    let dd_a = td.path().join("XcodeA.app/Contents/Developer");
    let dd_b = td.path().join("XcodeB.app/Contents/Developer");
    fs::create_dir_all(&dd_a).unwrap();
    fs::create_dir_all(&dd_b).unwrap();

    let rules_a = Arc::new(CertifiedRuleSet {
        xcode_build: "27A1".to_string(),
        options: BTreeMap::new(),
        helpers: BTreeMap::new(),
        externals: BTreeMap::new(),
    });
    let rules_b = Arc::new(CertifiedRuleSet {
        xcode_build: "27B2".to_string(),
        options: BTreeMap::new(),
        helpers: BTreeMap::new(),
        externals: BTreeMap::new(),
    });

    store_active_rules(&dd_a, 111, Some(Arc::clone(&rules_a)));
    store_active_rules(&dd_b, 222, Some(Arc::clone(&rules_b)));

    let key_a = normalize_developer_dir_key(&dd_a);
    let key_b = normalize_developer_dir_key(&dd_b);
    {
        let map = active_rules_map().lock().unwrap();
        assert_eq!(
            map.get(&key_a).map(|(_, r)| r.xcode_build.as_str()),
            Some("27A1")
        );
        assert_eq!(
            map.get(&key_b).map(|(_, r)| r.xcode_build.as_str()),
            Some("27B2")
        );
    }

    // Marking `dd_a` unreadable/empty (`None`) clears ONLY `dd_a` and leaves `dd_b` intact.
    store_active_rules(&dd_a, 111, None);
    {
        let map = active_rules_map().lock().unwrap();
        assert!(!map.contains_key(&key_a));
        assert_eq!(
            map.get(&key_b).map(|(_, r)| r.xcode_build.as_str()),
            Some("27B2")
        );
    }
    store_active_rules(&dd_b, 222, None);
}

/// Real Xcode 27.2 spec-insertion immunity + relative-order tamper rejection:
/// 1. Inserting an unrelated UI-only option at the very start of `Clang.xcspec` shifts every
///    downstream option's absolute `spec_order` by `+1`, yet MUST produce `0` drifted options and
///    keep all `19/19` Layer A Clang options certified (immune to future Xcode UI insertions).
/// 2. Tampering `spec_order` in the disk cache JSON to swap the relative order of two certified
///    Layer A options (`GCC_STRICT_ALIASING` vs `GCC_ENABLE_EXCEPTIONS`) MUST still fail
///    `verify_disk_cache_entry` and re-parse cleanly from disk.
#[test]
fn real_xcode_unrelated_option_insertion_preserves_certification_while_relative_order_tamper_fails()
{
    use crate::product_spec::rule_eval::{
        verify_batch_relative_order, LayerAReject, CLANG_LAYER_A_CANONICAL_ORDER,
    };

    let real_dd = std::env::var("DEVELOPER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/Applications/Xcode.app/Contents/Developer"));
    let Ok(real_build) = xcode_build_version(&real_dd) else {
        return;
    };
    if real_build != TOOL_OPTIONS_XCODE_BUILD {
        return;
    }
    let Ok(real_sets) = spec_sets(&real_dd, false) else {
        return;
    };
    let Some(real_set) = real_sets.first() else {
        return;
    };

    // Copy the real Xcode's 15 `.xcspec` files into a temporary fake Xcode.
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Xcode.app/Contents");
    let dd = app.join("Developer");
    let dst_dir = app.join("SharedFrameworks").join(SWIFTBUILD_SET);
    fs::create_dir_all(&dd).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();
    fs::write(
        app.join("version.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
             <plist version=\"1.0\"><dict><key>ProductBuildVersion</key><string>{real_build}</string></dict></plist>"
        ),
    )
    .unwrap();
    for src in real_set.iter().flatten() {
        let name = src.file_name().unwrap();
        fs::copy(src, dst_dir.join(name)).unwrap();
    }

    // Capture baseline `spec_order` before mutating `Clang.xcspec` so we prove the insertion
    // genuinely shifts downstream options' absolute `spec_order` by `+1`.
    let (_, baseline_stores) = load_or_compare_with_rules(&dd, &real_build, None);
    let baseline_aliasing_order = baseline_stores[0]
        .options
        .get("GCC_STRICT_ALIASING")
        .expect("GCC_STRICT_ALIASING in baseline")
        .defs[0]
        .spec_order;

    // 1. Insert an unrelated UI-only option at the start of `com.apple.compilers.llvm.clang.1_0`'s
    //    `Options = (` (explicitly anchored past `MessageCategoryInfoOptions = (`).
    let clang_path = dst_dir.join("Clang.xcspec");
    let orig_clang = fs::read_to_string(&clang_path).unwrap();
    let clang_ident_pos = orig_clang
        .find("com.apple.compilers.llvm.clang.1_0")
        .expect("main Clang spec identifier");
    let after_ident = &orig_clang[clang_ident_pos..];
    let mut offset_in_after = 0usize;
    let mut insert_at = None;
    for line in after_ident.split_inclusive('\n') {
        if line.trim_start().starts_with("Options = (") {
            insert_at = Some(clang_ident_pos + offset_in_after + line.len());
            break;
        }
        offset_in_after += line.len();
    }
    let insert_pos = insert_at.expect("line-anchored `Options = (` in main Clang spec block");
    let ui_opt = "                {\n                    Name = XCLOOM_UNRELATED_FUTURE_UI_OPT;\n                    Type = Boolean;\n                    DefaultValue = NO;\n                    DisplayName = \"Unrelated Future UI Option\";\n                },\n";
    let mut inserted_clang = String::with_capacity(orig_clang.len() + ui_opt.len());
    inserted_clang.push_str(&orig_clang[..insert_pos]);
    inserted_clang.push_str(ui_opt);
    inserted_clang.push_str(&orig_clang[insert_pos..]);
    assert_ne!(inserted_clang, orig_clang);
    fs::write(&clang_path, &inserted_clang).unwrap();

    let cache = td.path().join("cache");
    let mtime = version_plist_mtime(&dd);
    let file = cache_file(&cache, &dd, &real_build, mtime);
    let (comp, stores) = load_or_compare_with_rules(&dd, &real_build, Some(&file));
    let shifted_aliasing_order = stores[0]
        .options
        .get("GCC_STRICT_ALIASING")
        .expect("GCC_STRICT_ALIASING after insertion")
        .defs[0]
        .spec_order;
    assert_eq!(
        shifted_aliasing_order,
        baseline_aliasing_order + 1,
        "insertion at top of Clang Options = ( must shift GCC_STRICT_ALIASING spec_order by +1"
    );
    let ActiveXcodeSpecs::Compared {
        drift,
        spec_block_drift,
        ..
    } = &comp
    else {
        panic!("expected Compared after UI-only insertion, got {comp:?}");
    };
    assert!(
        drift.is_empty(),
        "unrelated UI-only insertion at top of Clang.xcspec must cause 0 option drift, got {} drifted: {:?}",
        drift.len(),
        drift.iter().take(5).collect::<Vec<_>>()
    );
    assert!(spec_block_drift.is_empty(), "{spec_block_drift:?}");

    let certified = certified_rules_from_compared(&comp, &stores[0]).expect("certified rules");
    let certified_layer_a_count = CLANG_LAYER_A_CANONICAL_ORDER
        .iter()
        .filter(|name| certified.get(name).is_some())
        .count();
    assert_eq!(
        certified_layer_a_count,
        CLANG_LAYER_A_CANONICAL_ORDER.len(),
        "all 19/19 Layer A Clang options must stay certified after unrelated UI option insertion"
    );
    assert_eq!(
        verify_batch_relative_order(&certified, CLANG_LAYER_A_CANONICAL_ORDER),
        Ok(CLANG_LAYER_A_CANONICAL_ORDER.to_vec())
    );

    // 2. Tamper `spec_order` in the disk cache JSON to swap `GCC_STRICT_ALIASING` and
    //    `GCC_ENABLE_EXCEPTIONS`: `verify_disk_cache_entry` MUST reject the cache and re-parse!
    let mut tampered: DiskSpecCacheEntry =
        serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(verify_disk_cache_entry(&tampered, &real_build));
    let exc_order = tampered.rules_by_set[0]
        .options
        .get("GCC_ENABLE_EXCEPTIONS")
        .unwrap()
        .defs[0]
        .spec_order;
    let alias_order = tampered.rules_by_set[0]
        .options
        .get("GCC_STRICT_ALIASING")
        .unwrap()
        .defs[0]
        .spec_order;
    assert!(exc_order < alias_order);
    tampered.rules_by_set[0]
        .options
        .get_mut("GCC_ENABLE_EXCEPTIONS")
        .unwrap()
        .defs[0]
        .spec_order = alias_order;
    tampered.rules_by_set[0]
        .options
        .get_mut("GCC_STRICT_ALIASING")
        .unwrap()
        .defs[0]
        .spec_order = exc_order;
    assert!(
        !verify_disk_cache_entry(&tampered, &real_build),
        "swapping relative spec_order of GCC_STRICT_ALIASING and GCC_ENABLE_EXCEPTIONS in disk cache must fail self-verification"
    );
    fs::write(&file, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let (_, reloaded_stores) = load_or_compare_with_rules(&dd, &real_build, Some(&file));
    let reloaded_exc = reloaded_stores[0]
        .options
        .get("GCC_ENABLE_EXCEPTIONS")
        .unwrap()
        .defs[0]
        .spec_order;
    let reloaded_alias = reloaded_stores[0]
        .options
        .get("GCC_STRICT_ALIASING")
        .unwrap()
        .defs[0]
        .spec_order;
    assert!(
        reloaded_exc < reloaded_alias,
        "reloaded store must discard tampered order ({reloaded_exc} < {reloaded_alias})"
    );

    // 3. Even on an in-memory `CertifiedRuleSet`, swapping relative `spec_order` fails
    //    `verify_batch_relative_order` with `RelativeOrderDrift`.
    let mut swapped_rules = (*certified).clone();
    swapped_rules
        .options
        .get_mut("GCC_ENABLE_EXCEPTIONS")
        .unwrap()
        .defs[0]
        .spec_order = alias_order;
    swapped_rules
        .options
        .get_mut("GCC_STRICT_ALIASING")
        .unwrap()
        .defs[0]
        .spec_order = exc_order;
    assert_eq!(
        verify_batch_relative_order(&swapped_rules, CLANG_LAYER_A_CANONICAL_ORDER),
        Err(LayerAReject::RelativeOrderDrift)
    );
}

#[test]
fn xcode26_without_darwin_libtool_compares_with_block_drift_while_xcode27_missing_it_fails_closed()
{
    let td = tempfile::tempdir().unwrap();
    let contents = td.path().join("Xcode_26.6.app/Contents");
    let dd = contents.join("Developer");
    fs::create_dir_all(&dd).unwrap();
    fs::write(
        contents.join("version.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict><key>ProductBuildVersion</key><string>17F113</string></dict></plist>\n",
    )
    .unwrap();

    // Populate both `XCBSpecifications.ideplugin` and split `SWBUniversalPlatform` /
    // `SWBApplePlatform` / `SWBCore` with all 14 Xcode 26 specs (NO `DarwinLibtool.xcspec`).
    let ideplugin = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/XCBSpecifications.ideplugin/Contents/Resources",
    );
    let universal = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/SWBUniversalPlatformPlugin.bundle/Contents/Frameworks/SWBUniversalPlatform.framework/Versions/A/Resources",
    );
    let apple = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/SWBApplePlatformPlugin.bundle/Contents/Frameworks/SWBApplePlatform.framework/Versions/A/Resources",
    );
    let swb_core = contents.join(
        "SharedFrameworks/SwiftBuild.framework/Versions/A/Frameworks/SWBCore.framework/Versions/A/Resources",
    );
    for d in [&ideplugin, &universal, &apple, &swb_core] {
        fs::create_dir_all(d).unwrap();
    }

    let write_spec = |dir: &Path, file: &str| {
        if !super::super::xcspec::CORE_TOOL_SPEC_FILES.contains(&file) {
            fs::write(dir.join(file), "()").unwrap();
            return;
        }
        let tool = file.trim_end_matches(".xcspec");
        let opts = if file == "Swift.xcspec" {
            r#"{ Name = XCLOOM_XCODE26_OPT; Type = String; DefaultValue = ""; CommandLineFlag = "-Dx26"; },"#
        } else {
            ""
        };
        fs::write(
            dir.join(file),
            format!("( {{ Identifier = test.{tool}; Type = Compiler; Options = ( {opts} ); }} )"),
        )
        .unwrap();
    };

    for &f in TOOL_SPEC_FILES {
        if f == "DarwinLibtool.xcspec" {
            continue;
        }
        write_spec(&ideplugin, f);
        let target_dir = match f {
            "Swift.xcspec" | "Clang.xcspec" | "Ld.xcspec" | "Libtool.xcspec" => &universal,
            "CoreBuildSystem.xcspec" | "NativeBuildSystem.xcspec" => &swb_core,
            _ => &apple,
        };
        write_spec(target_dir, f);
    }

    // 1. Pre-Xcode-27 (`17F113`) without `DarwinLibtool.xcspec` returns `Compared` (not
    //    `Unreadable`) AND records `BlockDrift::Removed` for Xcode 27's `darwin` Libtool block
    //    so eligibility stays fail-closed on Xcode 26.
    let res = check_xcode_at(&dd);
    match &res {
        ActiveXcodeSpecs::Compared {
            xcode_build,
            spec_sets: 1,
            options: 1,
            spec_block_drift,
            ..
        } => {
            assert_eq!(xcode_build, "17F113");
            assert!(
                spec_block_drift.iter().any(|b| {
                    b.tool == "Libtool"
                        && b.domain == "darwin"
                        && matches!(b.drift, BlockDrift::Removed)
                }),
                "missing DarwinLibtool.xcspec must still report darwin Libtool BlockDrift::Removed: {spec_block_drift:?}"
            );
        }
        other => {
            panic!("expected Compared for Xcode 26 without DarwinLibtool.xcspec, got {other:?}")
        }
    }
    // Strict `read_tool_specs` (used for snapshot regeneration) rejects missing DarwinLibtool.
    assert!(
        super::super::xcspec::read_tool_specs(&ideplugin).is_err(),
        "strict read_tool_specs must fail when DarwinLibtool.xcspec is absent"
    );
    let parsed = super::super::xcspec::read_tool_specs_with_optional(&ideplugin, true)
        .expect("read_tool_specs_with_optional(true) must succeed without DarwinLibtool.xcspec");
    assert!(
        parsed
            .options
            .iter()
            .any(|o| o.name == "XCLOOM_XCODE26_OPT"),
        "expected XCLOOM_XCODE26_OPT in {:?}",
        parsed.options
    );

    // 2. An Xcode 27+ build (`27B52`) completely missing `DarwinLibtool.xcspec` MUST fail closed
    //    as `Unreadable` (never silently downgraded to Xcode 26 optional mode).
    fs::write(
        contents.join("version.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict><key>ProductBuildVersion</key><string>27B52</string></dict></plist>\n",
    )
    .unwrap();
    let x27_missing = check_xcode_at(&dd);
    assert!(
        matches!(
            x27_missing,
            ActiveXcodeSpecs::Unreadable { ref reason, .. }
                if reason.contains("DarwinLibtool.xcspec")
        ),
        "Xcode 27 missing DarwinLibtool.xcspec everywhere must fail closed, got {x27_missing:?}"
    );

    // 3. Even on Xcode 26 (`17F113`), once `DarwinLibtool.xcspec` exists in `ideplugin`, omitting
    //    it from the split set MUST still fail closed as `Unreadable`.
    fs::write(
        contents.join("version.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict><key>ProductBuildVersion</key><string>17F113</string></dict></plist>\n",
    )
    .unwrap();
    fs::write(ideplugin.join("DarwinLibtool.xcspec"), "()").unwrap();
    let partial_res = check_xcode_at(&dd);
    assert!(
        matches!(
            partial_res,
            ActiveXcodeSpecs::Unreadable { ref reason, .. }
                if reason.contains("incomplete split specification set")
                    && reason.contains("DarwinLibtool.xcspec")
        ),
        "partial split set missing DarwinLibtool.xcspec must still fail closed, got {partial_res:?}"
    );
}
