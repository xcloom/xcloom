use super::*;
use xcloom_core::disk::DiskRoots;
use xcloom_core::units::format_bytes_binary;

fn write(path: &std::path::Path, bytes: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![7u8; bytes]).unwrap();
}

/// Every folder under the cache root is counted, not only the compilation cache: the audit
/// found `cache stats` reporting about a fifth of `du -sh ~/.cache/xcloom`.
#[test]
fn cache_stats_counts_every_folder_under_the_root_with_its_cleaner() {
    let home = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(home.path());
    let root = roots.xcloom_cache_dir.clone();
    write(&root.join("derived-data/App-1/Build/obj"), 3 * 1024 * 1024);
    write(
        &root.join("xcode-shared/ModuleCache/m.pcm"),
        2 * 1024 * 1024,
    );
    write(&root.join("cas-l1/aa/blob"), 512 * 1024);
    write(&root.join("mystery-tool/state.bin"), 40 * 1024);
    write(&root.join("file-hashes-v3.json"), 8 * 1024);

    let dirs = cache_root_usage(&root).unwrap();
    let names: Vec<&str> = dirs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "derived-data",
            "xcode-shared",
            "cas-l1",
            "mystery-tool",
            ROOT_FILES_ROW
        ]
    );
    let measured: u64 = dirs.iter().map(|d| d.usage.allocated_bytes).sum();
    // Only the root directory's own entry is left out of the rows.
    let whole = xcloom_core::disk::measure_path(&root)
        .unwrap()
        .allocated_bytes;
    assert!(whole - measured <= 64 * 1024, "rows {measured} of {whole}");
    assert!(measured >= 5 * 1024 * 1024 + 512 * 1024, "{measured}");

    let report = crate::disk_cli::scan_cache_categories_in(roots, LOCAL_CACHE_CATEGORIES).unwrap();
    let mut doc = local_cache_stats_doc(&report);
    add_cache_root(&mut doc, &root, &dirs);
    assert_eq!(doc["cache_root_allocated_bytes"], measured);
    assert!(doc["categories"].is_array(), "older fields stay: {doc}");
    let row = |name: &str| {
        doc["dirs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        row("derived-data")["clean_command"],
        "xcloom clean (in each project)"
    );
    assert_eq!(row("mystery-tool")["clean_command"], Value::Null);
    assert_eq!(row(ROOT_FILES_ROW)["path"], Value::Null);
    assert_eq!(row("cas-l1")["path"], json!(root.join("cas-l1")),);

    let text = render_local_stats(&doc, Some(home.path()));
    assert!(text.starts_with("XCLoom cache ~/.cache/xcloom\n"), "{text}");
    let line = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .unwrap_or_else(|| panic!("no {name} row:\n{text}"))
            .to_string()
    };
    for d in &dirs {
        let l = line(&d.name);
        assert!(
            l.contains(&format_bytes_binary(d.usage.allocated_bytes)),
            "{l}"
        );
    }
    assert!(line("mystery-tool").trim_end().ends_with('-'), "{text}");
    assert!(line("cas-l1").contains("xcloom cache gc"), "{text}");
    assert!(
        text.contains(&format!("Total on disk: {}", format_bytes_binary(measured))),
        "{text}"
    );
    assert!(!text.contains(" MB") && !text.contains(" KB"), "{text}");
}

#[test]
fn cache_stats_on_a_missing_root_says_empty() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".cache/xcloom");
    let dirs = cache_root_usage(&root).unwrap();
    assert!(dirs.is_empty());
    let mut doc = json!({ "scope": "local" });
    add_cache_root(&mut doc, &root, &dirs);
    let text = render_local_stats(&doc, Some(home.path()));
    assert!(
        text.starts_with("XCLoom cache ~/.cache/xcloom: empty"),
        "{text}"
    );
    assert_eq!(doc["cache_root_allocated_bytes"], 0);
}

/// The `cache --help` list names no older command. That the older names still run is
/// covered by `older_cache_commands_are_hidden_and_their_cache_subcommands_take_every_flag`.
#[test]
fn cache_help_names_no_older_commands() {
    let mut cmd = crate::help_groups::grouped_command_at(false, 100);
    let help = cmd
        .find_subcommand_mut("cache")
        .unwrap()
        .render_help()
        .to_string();
    for old in [
        "cas-gc",
        "cas-serve",
        "cas serve",
        "cas sync-direct",
        "same as",
    ] {
        assert!(!help.contains(old), "{old}: {help}");
    }
    assert!(help.contains("serve-plugin"), "{help}");
}
