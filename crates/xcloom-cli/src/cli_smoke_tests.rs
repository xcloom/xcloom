//! Targeted unit tests for CLI subcommands (`merge`, `feel`, `repro`, `branch`, `sandbox`),
//! `xcloom init --merge-drivers`, and the 5 corresponding MCP tools.

use crate::branches_cli::run_mcp_branch;
use crate::feel_cli::run_mcp_feel;
use crate::merge_cli::run_mcp_merge;
use crate::repro_cli::run_mcp_repro;
use crate::sandbox_cli::run_mcp_sandbox;
use crate::{run_init, Cli, InitOptions};
use clap::Parser;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use xcloom_branches::{BeforeAfterPreviewHashes, BranchManifest, SwitchGear};
use xcloom_feel::{FeelAuditReport, MetricState};
use xcloom_merge::{
    parse_pbxproj, serialize_pbxproj, verify_pbxproj_integrity, ArrayItem, DictEntry, PbxDocument,
    PbxValue,
};
use xcloom_repro::{
    ExchangeBody, KeychainShadowManifest, NetworkExchange, RawKeychainItem, ReproCapsulePayload,
    VirtualClockSpec, KEYCHAIN_SHADOW_PREFIX, REDACTED_PREFIX,
};
use xcloom_sandbox::{encode_rgba_to_png, RgbaFrame as SandboxRgbaFrame};

fn render_minimal_pbxproj(extra_files: &[(&str, &str, &str)], swift_version: &str) -> String {
    let mut group_children = vec![ArrayItem::string(
        "111111111111111111111101",
        Some("main.swift".into()),
    )];
    let mut source_files = vec![ArrayItem::string(
        "222222222222222222222201",
        Some("main.swift in Sources".into()),
    )];
    let mut objects = vec![
        DictEntry::with_comments(
            "111111111111111111111101",
            Some("main.swift".into()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("lastKnownFileType", "sourcecode.swift"),
                DictEntry::string("path", "main.swift"),
                DictEntry::string("sourceTree", "<group>"),
            ]),
            None,
        ),
        DictEntry::with_comments(
            "222222222222222222222201",
            Some("main.swift in Sources".into()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXBuildFile"),
                DictEntry::string("fileRef", "111111111111111111111101"),
            ]),
            None,
        ),
    ];

    for (fref_id, bf_id, path) in extra_files {
        group_children.push(ArrayItem::string(*fref_id, Some((*path).into())));
        source_files.push(ArrayItem::string(
            *bf_id,
            Some(format!("{path} in Sources")),
        ));
        objects.push(DictEntry::with_comments(
            *fref_id,
            Some((*path).into()),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("lastKnownFileType", "sourcecode.swift"),
                DictEntry::string("path", *path),
                DictEntry::string("sourceTree", "<group>"),
            ]),
            None,
        ));
        objects.push(DictEntry::with_comments(
            *bf_id,
            Some(format!("{path} in Sources")),
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXBuildFile"),
                DictEntry::string("fileRef", *fref_id),
            ]),
            None,
        ));
    }

    objects.extend([
        DictEntry::new(
            "333333333333333333333301",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXFileReference"),
                DictEntry::string("explicitFileType", "compiled.mach-o.executable"),
                DictEntry::string("path", "App"),
                DictEntry::string("sourceTree", "BUILT_PRODUCTS_DIR"),
            ]),
        ),
        DictEntry::new(
            "444444444444444444444401",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXGroup"),
                DictEntry::new("children", PbxValue::Array(group_children)),
                DictEntry::string("sourceTree", "<group>"),
            ]),
        ),
        DictEntry::new(
            "555555555555555555555501",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXSourcesBuildPhase"),
                DictEntry::new("files", PbxValue::Array(source_files)),
            ]),
        ),
        DictEntry::new(
            "666666666666666666666601",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "XCBuildConfiguration"),
                DictEntry::string("name", "Debug"),
                DictEntry::new(
                    "buildSettings",
                    PbxValue::Dict(vec![DictEntry::string("SWIFT_VERSION", swift_version)]),
                ),
            ]),
        ),
        DictEntry::new(
            "777777777777777777777701",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "XCConfigurationList"),
                DictEntry::new(
                    "buildConfigurations",
                    PbxValue::Array(vec![ArrayItem::string("666666666666666666666601", None)]),
                ),
                DictEntry::string("defaultConfigurationName", "Debug"),
            ]),
        ),
        DictEntry::new(
            "888888888888888888888801",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXNativeTarget"),
                DictEntry::string("buildConfigurationList", "777777777777777777777701"),
                DictEntry::new(
                    "buildPhases",
                    PbxValue::Array(vec![ArrayItem::string("555555555555555555555501", None)]),
                ),
                DictEntry::string("name", "App"),
                DictEntry::string("productName", "App"),
                DictEntry::string("productReference", "333333333333333333333301"),
            ]),
        ),
        DictEntry::new(
            "999999999999999999999901",
            PbxValue::Dict(vec![
                DictEntry::string("isa", "PBXProject"),
                DictEntry::string("buildConfigurationList", "777777777777777777777701"),
                DictEntry::string("mainGroup", "444444444444444444444401"),
                DictEntry::new(
                    "targets",
                    PbxValue::Array(vec![ArrayItem::string("888888888888888888888801", None)]),
                ),
            ]),
        ),
    ]);

    let doc = PbxDocument {
        header: Some("// !$*UTF8*$!".to_string()),
        root: vec![
            DictEntry::string("archiveVersion", "1"),
            DictEntry::string("objectVersion", "56"),
            DictEntry::new("objects", PbxValue::Dict(objects)),
            DictEntry::string("rootObject", "999999999999999999999901"),
        ],
    };
    serialize_pbxproj(&doc)
}

fn write_solid_png(path: &Path, w: u32, h: u32, r: u8, g: u8, b: u8) {
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        rgba.extend_from_slice(&[r, g, b, 255]);
    }
    let frame = SandboxRgbaFrame::new(w, h, rgba).unwrap();
    let png = encode_rgba_to_png(&frame).unwrap();
    fs::write(path, png).unwrap();
}

#[test]
fn wave2_cli_subcommands_parse_with_global_json_flag() {
    let cases: &[&[&str]] = &[
        &["xcloom", "merge", "pbxproj", "b", "o", "t", "--json"],
        &[
            "xcloom",
            "--json",
            "merge",
            "xcstrings",
            "b",
            "o",
            "t",
            "--out",
            "m",
        ],
        &[
            "xcloom",
            "merge",
            "check-migrations",
            "./migrations",
            "--json",
        ],
        &[
            "xcloom",
            "merge",
            "install-git-driver",
            "--repo",
            ".",
            "--json",
        ],
        &["xcloom", "init", "--repo", ".", "--merge-drivers", "--json"],
        &[
            "xcloom",
            "feel",
            "audit-frames",
            "./frames",
            "--fps",
            "60",
            "--json",
        ],
        &[
            "xcloom",
            "feel",
            "build-probe",
            "--out",
            "./probe.dylib",
            "--json",
        ],
        &["xcloom", "feel", "trait-matrix", "--json"],
        &[
            "xcloom",
            "feel",
            "inspect-report",
            "./report.json",
            "--json",
        ],
        &[
            "xcloom",
            "repro",
            "slice-sqlite",
            "--source",
            "a.db",
            "--out",
            "b.db",
            "--query",
            "SELECT id FROM items",
            "--json",
        ],
        &[
            "xcloom",
            "repro",
            "pack",
            "--input-dir",
            "in",
            "--out",
            "out.xclr",
            "--key-hex",
            "00",
            "--json",
        ],
        &[
            "xcloom",
            "repro",
            "unpack",
            "--capsule",
            "out.xclr",
            "--out-dir",
            "sb",
            "--key-hex",
            "00",
            "--json",
        ],
        &[
            "xcloom",
            "repro",
            "build-shims",
            "--out-dir",
            "shims",
            "--json",
        ],
        &[
            "xcloom", "branch", "classify", "--base", "a", "--target", "b", "--json",
        ],
        &[
            "xcloom",
            "branch",
            "erase-opaque",
            "--input",
            "A.swift",
            "--out",
            "B.swift",
            "--json",
        ],
        &[
            "xcloom",
            "branch",
            "pack",
            "--input-dir",
            "in",
            "--out",
            "out.xcbr",
            "--key-hex",
            "00",
            "--sequence",
            "1",
            "--json",
        ],
        &[
            "xcloom",
            "branch",
            "unpack",
            "--bundle",
            "out.xcbr",
            "--out-dir",
            "out",
            "--key-hex",
            "00",
            "--branch",
            "feat-1",
            "--commit",
            "abc123",
            "--json",
        ],
        &[
            "xcloom",
            "branch",
            "switch-device",
            "--room-id",
            "rm_1",
            "--branch",
            "feat-1",
            "--gear",
            "incremental-ota",
            "--json",
        ],
        &[
            "xcloom", "branch", "sandbox", "--root", "root", "fork", "feat-1", "--json",
        ],
        &[
            "xcloom",
            "sandbox",
            "build-peripherals",
            "--out",
            "vp.dylib",
            "--json",
        ],
        &[
            "xcloom",
            "sandbox",
            "compose-board",
            "--manifest",
            "m.json",
            "--out",
            "board.png",
            "--json",
        ],
        &[
            "xcloom",
            "sandbox",
            "chaos-check",
            "--mode",
            "http-fault",
            "--status",
            "502",
            "--json",
        ],
    ];
    for argv in cases {
        let cli = Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed {argv:?}: {e}"));
        assert!(cli.json, "expected global --json for {argv:?}");
    }
}

#[test]
fn mcp_merge_pbxproj_xcstrings_migrations_and_init_merge_drivers() {
    let td = TempDir::new().unwrap();
    let base_p = td.path().join("base.pbxproj");
    let ours_p = td.path().join("ours.pbxproj");
    let theirs_p = td.path().join("theirs.pbxproj");

    fs::write(&base_p, render_minimal_pbxproj(&[], "5.0")).unwrap();
    fs::write(
        &ours_p,
        render_minimal_pbxproj(
            &[(
                "AAAAAAAAAAAAAAAAAAAAAA01",
                "BBBBBBBBBBBBBBBBBBBBBB01",
                "FeatureA.swift",
            )],
            "5.0",
        ),
    )
    .unwrap();
    fs::write(
        &theirs_p,
        render_minimal_pbxproj(
            &[(
                "CCCCCCCCCCCCCCCCCCCCCC01",
                "DDDDDDDDDDDDDDDDDDDDDD01",
                "FeatureB.swift",
            )],
            "5.0",
        ),
    )
    .unwrap();

    // In-place Git merge driver contract (omitting `out` overwrites `ours`).
    let merge_out: Value = serde_json::from_str(
        &run_mcp_merge(&json!({
            "action": "pbxproj",
            "base": base_p,
            "ours": ours_p,
            "theirs": theirs_p,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(merge_out["ok"], true);
    assert_eq!(merge_out["in_place"], true);
    assert_eq!(merge_out["integrity_verified"], true);
    let merged_text = fs::read_to_string(&ours_p).unwrap();
    assert!(merged_text.contains("FeatureA.swift"));
    assert!(merged_text.contains("FeatureB.swift"));
    let parsed_doc = parse_pbxproj(&merged_text).unwrap();
    assert!(verify_pbxproj_integrity(&parsed_doc).is_ok());

    // Divergent SWIFT_VERSION triggers a real semantic conflict error.
    let conflict_ours = td.path().join("c_ours.pbxproj");
    let conflict_theirs = td.path().join("c_theirs.pbxproj");
    fs::write(&conflict_ours, render_minimal_pbxproj(&[], "5.9")).unwrap();
    fs::write(&conflict_theirs, render_minimal_pbxproj(&[], "6.0")).unwrap();
    assert!(run_mcp_merge(&json!({
        "action": "pbxproj",
        "base": base_p,
        "ours": conflict_ours,
        "theirs": conflict_theirs,
    }))
    .is_err());

    // Localizable.xcstrings clean merge (different locales on same key).
    let xs_base = td.path().join("base.xcstrings");
    let xs_ours = td.path().join("ours.xcstrings");
    let xs_theirs = td.path().join("theirs.xcstrings");
    fs::write(
        &xs_base,
        r#"{"sourceLanguage":"en","strings":{"hello":{"localizations":{"en":{"stringUnit":{"state":"translated","value":"Hello"}}}}},"version":"1.0"}"#,
    )
    .unwrap();
    fs::write(
        &xs_ours,
        r#"{"sourceLanguage":"en","strings":{"hello":{"localizations":{"en":{"stringUnit":{"state":"translated","value":"Hello"}},"ja":{"stringUnit":{"state":"translated","value":"こんにちは"}}}}},"version":"1.0"}"#,
    )
    .unwrap();
    fs::write(
        &xs_theirs,
        r#"{"sourceLanguage":"en","strings":{"hello":{"localizations":{"en":{"stringUnit":{"state":"translated","value":"Hello"}},"fr":{"stringUnit":{"state":"translated","value":"Bonjour"}}}}},"version":"1.0"}"#,
    )
    .unwrap();
    let xs_res: Value = serde_json::from_str(
        &run_mcp_merge(&json!({
            "action": "xcstrings",
            "base": xs_base,
            "ours": xs_ours,
            "theirs": xs_theirs,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(xs_res["ok"], true);
    let merged_xs = fs::read_to_string(&xs_ours).unwrap();
    assert!(merged_xs.contains("こんにちは") && merged_xs.contains("Bonjour"));

    // Migration collision guard catches duplicate 0015 prefixes.
    let mig_dir = td.path().join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(mig_dir.join("0015_users.sql"), "CREATE TABLE u(id INT);").unwrap();
    let clean_mig: Value = serde_json::from_str(
        &run_mcp_merge(&json!({"action": "check_migrations", "dir": mig_dir})).unwrap(),
    )
    .unwrap();
    assert_eq!(clean_mig["ok"], true);
    fs::write(mig_dir.join("0015_orders.sql"), "CREATE TABLE o(id INT);").unwrap();
    assert!(run_mcp_merge(&json!({"action": "check_migrations", "dir": mig_dir})).is_err());

    // `xcloom init --merge-drivers` + idempotent `install_git_driver`.
    let repo = td.path().join("app_repo");
    fs::create_dir_all(repo.join("App.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    fs::write(
        repo.join("App.xcodeproj/xcshareddata/xcschemes/App.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q"])
        .status()
        .unwrap()
        .success());
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    run_init(
        &repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: true,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    // `init` keeps the rules in the clone's own attributes file, out of `git status`.
    let local = fs::read_to_string(repo.join(".git/info/attributes")).unwrap();
    assert!(local.contains("*.pbxproj merge=xcloom-pbxproj"));
    assert!(local.contains("*.xcstrings merge=xcloom-xcstrings"));
    assert!(!repo.join(".gitattributes").exists());

    // The MCP action writes the committable `.gitattributes`, once.
    run_mcp_merge(&json!({"action": "install_git_driver", "repo_dir": repo})).unwrap();
    let attrs_once = fs::read_to_string(repo.join(".gitattributes")).unwrap();
    assert!(attrs_once.contains("*.pbxproj merge=xcloom-pbxproj"));
    assert!(attrs_once.contains("*.xcstrings merge=xcloom-xcstrings"));

    // Second call must be idempotent (zero duplicate lines).
    let second: Value = serde_json::from_str(
        &run_mcp_merge(&json!({"action": "install_git_driver", "repo_dir": repo})).unwrap(),
    )
    .unwrap();
    assert_eq!(second["added_attributes"].as_array().unwrap().len(), 0);
    assert_eq!(second["attributes_written"], false);
    assert_eq!(
        fs::read_to_string(repo.join(".gitattributes")).unwrap(),
        attrs_once
    );
}

#[test]
fn mcp_feel_audit_frames_trait_matrix_and_inspect_report() {
    let td = TempDir::new().unwrap();

    // Missing directory returns unavailable error (never fabricated metrics).
    let missing_err = run_mcp_feel(&json!({
        "action": "audit_frames",
        "frames_dir": td.path().join("missing"),
    }))
    .unwrap_err();
    let missing_val: Value = serde_json::from_str(&missing_err.to_string()).unwrap();
    assert_eq!(missing_val["visual_stability"]["state"], "unavailable");

    // 3-frame flash sequence detects 1 VISUAL_FLICKER event and fails closed (Err with ok=false JSON).
    let frames_dir = td.path().join("frames");
    fs::create_dir_all(&frames_dir).unwrap();
    write_solid_png(&frames_dir.join("001.png"), 12, 12, 20, 20, 20);
    write_solid_png(&frames_dir.join("002.png"), 12, 12, 250, 250, 250);
    write_solid_png(&frames_dir.join("003.png"), 12, 12, 20, 20, 20);

    let audit_err = run_mcp_feel(&json!({
        "action": "audit_frames",
        "frames_dir": frames_dir,
        "fps": 120,
    }))
    .unwrap_err();
    let audit: Value = serde_json::from_str(&audit_err.to_string()).unwrap();
    assert_eq!(audit["ok"], false);
    assert_eq!(audit["visual_stability"]["state"], "measured");
    assert_eq!(audit["flicker_count"], 1);
    assert_eq!(audit["stable"], false);

    // Steady 3-frame sequence passes cleanly with ok=true.
    let steady_dir = td.path().join("frames_steady");
    fs::create_dir_all(&steady_dir).unwrap();
    write_solid_png(&steady_dir.join("001.png"), 12, 12, 100, 100, 100);
    write_solid_png(&steady_dir.join("002.png"), 12, 12, 100, 100, 100);
    write_solid_png(&steady_dir.join("003.png"), 12, 12, 100, 100, 100);
    let steady: Value = serde_json::from_str(
        &run_mcp_feel(&json!({
            "action": "audit_frames",
            "frames_dir": steady_dir,
            "fps": 120,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(steady["ok"], true);
    assert_eq!(steady["flicker_count"], 0);
    assert_eq!(steady["flicker_stable"], true);

    // TraitSweepMatrix emits all 8 canonical combinations.
    let tm: Value =
        serde_json::from_str(&run_mcp_feel(&json!({"action": "trait_matrix"})).unwrap()).unwrap();
    assert_eq!(tm["combination_count"], 8);

    // Inspecting a serialized FeelAuditReport preserves MetricState::Unavailable and returns Err on failed evaluation.
    let rep_path = td.path().join("feel_report.json");
    let unavail = FeelAuditReport::unavailable("probe not attached");
    assert_eq!(
        unavail.hitches,
        MetricState::unavailable("probe not attached")
    );
    fs::write(&rep_path, serde_json::to_vec_pretty(&unavail).unwrap()).unwrap();
    let inspected_err = run_mcp_feel(&json!({
        "action": "inspect_report",
        "report_path": rep_path,
    }))
    .unwrap_err();
    let inspected: Value = serde_json::from_str(&inspected_err.to_string()).unwrap();
    assert_eq!(inspected["report"]["hitches"]["state"], "unavailable");
    assert_eq!(inspected["evaluation"]["passed"], false);
}

#[test]
fn mcp_repro_slice_sqlite_and_xclr_pack_unpack_roundtrip() {
    let td = TempDir::new().unwrap();
    let src_db = td.path().join("source.sqlite");
    let slice_db = td.path().join("slice.sqlite");

    let conn = rusqlite::Connection::open(&src_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT);
         INSERT INTO notes VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma');",
    )
    .unwrap();
    drop(conn);

    let slice_res: Value = serde_json::from_str(
        &run_mcp_repro(&json!({
            "action": "slice_sqlite",
            "source": src_db,
            "out": slice_db,
            "queries": ["SELECT id FROM notes WHERE id = 2"],
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(slice_res["ok"], true);
    assert_eq!(slice_res["slice_report"]["total_rows_copied"], 1);
    assert_eq!(slice_res["slice_report"]["integrity_check"], "ok");

    let in_dir = td.path().join("capsule_in");
    fs::create_dir_all(&in_dir).unwrap();
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::from_raw_items(&[RawKeychainItem {
            service: "com.acme.repro".to_string(),
            account: "user1".to_string(),
            access_group: None,
            secret_bytes: b"raw-secret-jwt-value".to_vec(),
        }]),
        user_defaults_json: json!({"access_token": "tok_live_secret_abc", "theme": "dark"}),
        sqlite_slices: BTreeMap::from([("notes.sqlite".to_string(), fs::read(&slice_db).unwrap())]),
        network_exchanges: vec![NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/notes".to_string(),
            request_headers: BTreeMap::from([(
                "Authorization".to_string(),
                "Bearer super-secret-bearer".to_string(),
            )]),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::new(),
            body: ExchangeBody::Bytes {
                data: br#"{"ok":true}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_798_761_598_000,
        }],
        ui_breadcrumbs: vec![],
    };
    fs::write(
        in_dir.join("capsule.json"),
        serde_json::to_vec_pretty(&payload).unwrap(),
    )
    .unwrap();

    let key_hex = hex::encode([0x11u8; 32]);
    let capsule_file = td.path().join("bug.xclr");
    let pack_res: Value = serde_json::from_str(
        &run_mcp_repro(&json!({
            "action": "pack",
            "input_dir": in_dir,
            "out": capsule_file,
            "key_hex": key_hex,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pack_res["ok"], true);
    assert!(capsule_file.is_file());

    let out_dir = td.path().join("hydrated");
    let unpack_res: Value = serde_json::from_str(
        &run_mcp_repro(&json!({
            "action": "unpack",
            "capsule": capsule_file,
            "out_dir": out_dir,
            "key_hex": key_hex,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unpack_res["ok"], true);
    let defaults_txt = fs::read_to_string(out_dir.join("repro/user_defaults.json")).unwrap();
    assert!(defaults_txt.contains(REDACTED_PREFIX));
    assert!(!defaults_txt.contains("tok_live_secret_abc"));
    let kc_tsv = fs::read_to_string(out_dir.join("repro/keychain_shadow.tsv")).unwrap();
    assert!(kc_tsv.contains(KEYCHAIN_SHADOW_PREFIX));
    assert!(!kc_tsv.contains("raw-secret-jwt-value"));
    assert!(out_dir.join("sqlite/notes.sqlite").is_file());
}

#[test]
fn mcp_branch_classify_erase_pack_unpack_and_sandbox() {
    let td = TempDir::new().unwrap();
    let base_swift = td.path().join("Base.swift");
    let target_swift = td.path().join("Target.swift");
    fs::write(
        &base_swift,
        "import SwiftUI\nstruct CardView: View {\n    var body: some View {\n        Text(label())\n    }\n    func label() -> String { \"A\" }\n}\n",
    )
    .unwrap();
    fs::write(
        &target_swift,
        "import SwiftUI\nstruct CardView: View {\n    var body: some View {\n        Text(label())\n    }\n    func label() -> String { \"B\" }\n}\n",
    )
    .unwrap();

    let gear: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "classify",
            "base": base_swift,
            "target": target_swift,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(gear["switch_gear"]["gear"], "in_process_dylib");

    let staged_swift = td.path().join("Staged.swift");
    let erased: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "erase_opaque",
            "input": base_swift,
            "out": staged_swift,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(erased["rewritten_count"], 1);
    assert!(fs::read_to_string(&staged_swift)
        .unwrap()
        .contains("AnyView"));

    // Pack and unpack XCBR bundle.
    let pkg_dir = td.path().join("branch_pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let manifest = BranchManifest {
        branch_name: "feat/card-refresh".to_string(),
        base_commit: "1111111".to_string(),
        head_commit: "2222222".to_string(),
        switch_gear: SwitchGear::InProcessDylib,
        api_base_override: None,
        agent_session_id: None,
        dylib_bytes: vec![0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3, 4],
        assets_car_bytes: None,
        before_after_preview_hashes: BeforeAfterPreviewHashes {
            before_sha256: "a".repeat(64),
            after_sha256: "b".repeat(64),
            route_previews: BTreeMap::new(),
        },
    };
    fs::write(
        pkg_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let key_hex = hex::encode([0x22u8; 32]);
    let xcbr_file = td.path().join("card.xcbr");
    let packed: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "pack",
            "input_dir": pkg_dir,
            "out": xcbr_file,
            "key_hex": key_hex,
            "sequence": 1,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(packed["ok"], true);

    let unpacked_dir = td.path().join("branch_unpacked");
    let unpacked: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "unpack",
            "bundle": xcbr_file,
            "out_dir": unpacked_dir,
            "key_hex": key_hex,
            "branch": "feat/card-refresh",
            "commit": "2222222",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unpacked["branch_name"], "feat/card-refresh");
    assert_eq!(
        fs::read(unpacked_dir.join("branch.dylib")).unwrap(),
        manifest.dylib_bytes
    );

    // APFS clonefile sandbox init -> fork -> reset.
    let seed_src = td.path().join("seed_src");
    fs::create_dir_all(&seed_src).unwrap();
    fs::write(seed_src.join("state.txt"), "clean-seed").unwrap();
    let sb_root = td.path().join("sandboxes");
    run_mcp_branch(&json!({
        "action": "sandbox_init",
        "root": sb_root,
        "seed": seed_src,
    }))
    .unwrap();
    let forked: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "sandbox_fork",
            "root": sb_root,
            "branch_id": "feat-a",
        }))
        .unwrap(),
    )
    .unwrap();
    let branch_dir = Path::new(forked["path"].as_str().unwrap());
    fs::write(branch_dir.join("state.txt"), "dirty-branch").unwrap();
    run_mcp_branch(&json!({
        "action": "sandbox_reset",
        "root": sb_root,
        "branch_id": "feat-a",
    }))
    .unwrap();
    assert_eq!(
        fs::read_to_string(branch_dir.join("state.txt")).unwrap(),
        "clean-seed"
    );
}

#[tokio::test]
async fn mcp_sandbox_compose_board_and_chaos_check() {
    let td = TempDir::new().unwrap();
    let main_png = td.path().join("main.png");
    let widget_png = td.path().join("widget.png");
    write_solid_png(&main_png, 20, 30, 10, 80, 200);
    write_solid_png(&widget_png, 16, 16, 220, 120, 30);

    let manifest = td.path().join("board_manifest.json");
    fs::write(
        &manifest,
        serde_json::to_vec_pretty(&json!({
            "main_app": main_png,
            "home_widget": widget_png,
            "dynamic_island": null,
        }))
        .unwrap(),
    )
    .unwrap();
    let out_png = td.path().join("board.png");
    let board: Value = serde_json::from_str(
        &run_mcp_sandbox(&json!({
            "action": "compose_board",
            "manifest": manifest,
            "out": out_png,
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(board["wrote_output"], true);
    assert_eq!(board["captured_count"], 2);
    assert_eq!(board["unavailable_count"], 2);
    assert_eq!(board["no_overlaps"], true);
    assert!(out_png.is_file());

    // Every `mode` the MCP schema advertises must pass a live chaos check.
    let tools = crate::mcp_server::mcp_tools_schema();
    let sandbox_tool = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xcloom_sandbox")
        .expect("xcloom_sandbox tool in MCP schema");
    let schema_modes: Vec<&str> = sandbox_tool["inputSchema"]["properties"]["mode"]["enum"]
        .as_array()
        .expect("xcloom_sandbox mode enum")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        schema_modes,
        [
            "clean",
            "http-fault",
            "mid-stream-cut",
            "blackhole",
            "tcp-reset"
        ]
    );

    // Chaos proxy verification across all five modes.
    for (mode, extra) in [
        ("clean", json!({})),
        ("http-fault", json!({"status": 502})),
        ("mid-stream-cut", json!({"cut_bytes": 48})),
        ("blackhole", json!({})),
        ("tcp-reset", json!({})),
    ] {
        let mut req = json!({"action": "chaos_check", "mode": mode});
        if let Some(map) = extra.as_object() {
            for (k, v) in map {
                req[k] = v.clone();
            }
        }
        let res: Value = serde_json::from_str(&run_mcp_sandbox(&req).await.unwrap()).unwrap();
        assert_eq!(res["verified"], true, "mode {mode} failed: {res}");
    }
}

#[test]
fn mcp_schema_and_skill_dispatch_fit_within_small_worker_stack() {
    // Regression guard for Linux debug tokio-rt-worker stack overflow when `xcloom mcp`
    // builds the 28-tool schema and 51-subcommand clap tree on a worker thread.
    let handle = std::thread::Builder::new()
        .name("small-stack-mcp-check".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let tools = crate::mcp_server::mcp_tools_schema();
                assert_eq!(
                    tools.as_array().unwrap().len(),
                    crate::expected_mcp_tool_count()
                );
                assert_eq!(
                    crate::cli_subcommands_list().len(),
                    crate::expected_cli_subcommand_count()
                );
                let resp = crate::mcp_server::handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 901,
                        "method": "tools/call",
                        "params": {
                            "name": "xcloom_skill",
                            "arguments": { "action": "check" }
                        }
                    }),
                    &tools,
                )
                .await
                .unwrap();
                assert_ne!(resp["result"]["isError"].as_bool(), Some(true), "{resp}");
            });
        })
        .unwrap();
    handle
        .join()
        .expect("small-stack MCP check must not overflow stack");
}
