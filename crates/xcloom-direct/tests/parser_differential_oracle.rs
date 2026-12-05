//! T1 Real-Tool Differential Oracles for the three offline/Linux fallback parsers in
//! `xcloom-direct`:
//! 1. `OpenStepParser` (`.pbxproj` ASCII plist) vs `/usr/bin/plutil -convert json -o -`
//!    (and `-convert xml1` / `-lint` for `<...>` data literals and syntax rejections).
//! 2. `try_parse_declarative_package_swift` (`Package.swift`) vs `xcrun swift package dump-package`.
//! 3. `.xcconfig` & `pbxproj` macro/conditional evaluator (`SettingsStack` / `PbxProject`) vs
//!    `xcodebuild -showBuildSettings -json`.
//!
//! All tests are self-contained (zero external repo dependencies) and fail loudly if Apple's
//! ground-truth oracle binaries are unavailable on macOS.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use plist::Value as PlistValue;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::pbxproj_build::{
    json_value_to_pbx_value, parse_openstep_pbxproj, OpenStepParser, PbxProject, PbxValue,
};
use xcloom_direct::spm_graph::try_parse_declarative_package_swift;

fn run_plutil_stdin(args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = Command::new("/usr/bin/plutil")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn /usr/bin/plutil (macOS oracle required)");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input)
        .expect("write stdin to plutil");
    child.wait_with_output().expect("wait for plutil")
}

fn plutil_json_to_pbx(input: &str) -> Result<PbxValue, String> {
    let out = run_plutil_stdin(&["-convert", "json", "-o", "-", "-"], input.as_bytes());
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let json: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("plutil json decode error: {e}"))?;
    json_value_to_pbx_value(&json).map_err(|e| format!("pbx convert error: {e}"))
}

fn plutil_xml1_to_plist(input: &str) -> Result<PlistValue, String> {
    let out = run_plutil_stdin(&["-convert", "xml1", "-o", "-", "-"], input.as_bytes());
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    PlistValue::from_reader_xml(Cursor::new(out.stdout))
        .map_err(|e| format!("xml1 plist decode error: {e}"))
}

fn plist_value_to_pbx(v: &PlistValue) -> PbxValue {
    match v {
        PlistValue::String(s) => PbxValue::String(s.clone()),
        PlistValue::Data(d) => PbxValue::Data(d.clone()),
        PlistValue::Array(a) => PbxValue::Array(a.iter().map(plist_value_to_pbx).collect()),
        PlistValue::Dictionary(d) => PbxValue::Dict(
            d.iter()
                .map(|(k, val)| (k.clone(), plist_value_to_pbx(val)))
                .collect(),
        ),
        PlistValue::Boolean(b) => PbxValue::String(if *b { "1" } else { "0" }.to_string()),
        PlistValue::Integer(i) => PbxValue::String(i.to_string()),
        PlistValue::Real(r) => PbxValue::String(r.to_string()),
        other => panic!("unexpected plist variant in OpenStep test: {other:?}"),
    }
}

#[test]
fn openstep_differential_oracle_matches_plutil_json_across_edge_vectors() {
    // Build a dictionary containing EVERY high-byte octal escape `\200`..`\377` (NeXTSTEP table)
    // plus 1/2/3-digit octal, non-octal terminators, and wraparound (`\400`..`\777`).
    let mut all_octal_dict = String::from("{\n");
    for byte in 0u16..=255 {
        all_octal_dict.push_str(&format!("  o{byte:03} = \"\\{byte:03o}\";\n"));
    }
    all_octal_dict.push_str(
        r#"  short_oct = "\0\7\77\1\12\18\79\128\400\401\501\777";
}"#,
    );

    // Deeply nested (16 levels) dicts & arrays.
    let mut deep_nested = String::new();
    for i in 0..16 {
        deep_nested.push_str(&format!("{{ k{i} = ("));
    }
    deep_nested.push_str("\"leaf\"");
    for _ in 0..16 {
        deep_nested.push_str(", ); }");
    }

    let strict_vectors: Vec<(&str, String)> = vec![
        ("all_256_octal_and_wraparound", all_octal_dict),
        (
            "standard_c_escapes_and_utf8_backslash",
            "{ esc = \"\\\"\\'\\\\\\a\\b\\f\\n\\r\\t\\v\"; uni = \"\\é\\中\"; unk = \"\\x\\z\\u0041\"; }"
                .to_string(),
        ),
        (
            "unicode_escapes_0_to_5_digits_and_surrogates",
            r#"{
                u0 = "\U";
                u1 = "\U4";
                u2 = "\U41";
                u3 = "\U041";
                u4 = "\U00E9";
                u5 = "\U00414";
                unonhex = "\Uxyz";
                cjk = "\U4E16\U754C";
                emoji = "\UD83D\UDE00\UD83D\UDE80";
                flag = "\UD83C\UDDF7\UD83C\UDDFA";
                lower_u = "\u0041\u1234";
            }"#
            .to_string(),
        ),
        (
            "comments_in_every_position_and_inside_quotes",
            "\u{FEFF}// !$*UTF8*$!\r\n/* top */ {\r\n\t/* k */ a /* eq */ = // line\r\n\t/* v */ \"http://example.com /* keep */ // keep\" /* semi */ ;\r\n\t\"\" = 'single // keep /* keep */ \\' \\\" \\n';\r\n\t/* cr-only comment */\r\n\tarr = ( /* 1 */ 1 /* c */ , /* 2 */ \"two\" , /* end */ );\r\n\t_unquoted$tok.path/a:b-c = _val$1.2/3:4-5;\r\n\tempty_arr = ();\r\n\tempty_dict = {};\r\n} // eof comment without newline"
                .to_string(),
        ),
        (
            "vertical_tab_and_form_feed_whitespace",
            "{\x0B\x0Ca\x0B=\x0C1;\x0B}".to_string(),
        ),
        ("crlf_and_multiline_string", "{\r\n\tml = \"line1\r\nline2\nline3\";\r\n}\r\n".to_string()),
        ("deep_16_level_nesting", deep_nested),
    ];

    for (name, input) in &strict_vectors {
        let plutil_val = plutil_json_to_pbx(input)
            .unwrap_or_else(|e| panic!("plutil rejected valid vector '{name}': {e}"));
        let strict_val = parse_openstep_pbxproj(input)
            .unwrap_or_else(|e| panic!("parse_openstep_pbxproj rejected '{name}': {e:#}"));
        let lenient_val = OpenStepParser::new(input)
            .parse_root()
            .unwrap_or_else(|e| panic!("OpenStepParser::new rejected '{name}': {e:#}"));
        assert_eq!(
            strict_val, plutil_val,
            "strict OpenStepParser diverged from plutil on vector '{name}'"
        );
        assert_eq!(
            lenient_val, plutil_val,
            "lenient OpenStepParser diverged from plutil on vector '{name}'"
        );
    }

    // Duplicate keys: lenient `OpenStepParser::new` matches `plutil`'s last-write-wins semantics,
    // while `parse_openstep_pbxproj` (strict zero-trust mode) rejects duplicates.
    let dup_input = "{ a = first; b = keep; a = second; }";
    let plutil_dup = plutil_json_to_pbx(dup_input).expect("plutil accepts duplicate keys");
    let lenient_dup = OpenStepParser::new(dup_input)
        .parse_root()
        .expect("lenient OpenStepParser accepts duplicate keys");
    assert_eq!(lenient_dup, plutil_dup);
    assert!(
        parse_openstep_pbxproj(dup_input).is_err(),
        "strict zero-trust parse_openstep_pbxproj must reject duplicate keys"
    );

    // Array root (non-dict): lenient parser matches plutil, strict rejects non-dict root.
    let arr_root = "(one, \"two\", (3, 4,),)";
    let plutil_arr = plutil_json_to_pbx(arr_root).expect("plutil accepts array root");
    let lenient_arr = OpenStepParser::new(arr_root)
        .parse_root()
        .expect("lenient OpenStepParser accepts array root");
    assert_eq!(lenient_arr, plutil_arr);
    assert!(parse_openstep_pbxproj(arr_root).is_err());
}

#[test]
fn openstep_differential_oracle_matches_plutil_xml1_for_data_and_rejections() {
    let data_vectors = [
        ("empty_data", "{ a = <>; }"),
        ("ws_only_data", "{ a = <  \n\t\r >; }"),
        ("hex_groups", "{ a = <dead beef 00ff>; b = <DE AD BE EF>; }"),
        ("single_byte", "{ a = <0f>; }"),
    ];
    for (name, input) in data_vectors {
        let plutil_pl = plutil_xml1_to_plist(input)
            .unwrap_or_else(|e| panic!("plutil xml1 rejected '{name}': {e}"));
        let expected = plist_value_to_pbx(&plutil_pl);
        let actual = parse_openstep_pbxproj(input)
            .unwrap_or_else(|e| panic!("parse_openstep_pbxproj rejected '{name}': {e:#}"));
        assert_eq!(
            actual, expected,
            "data literal vector '{name}' diverged from plutil xml1"
        );
    }

    // Malformed OpenStep inputs that BOTH Apple `plutil -lint` and `OpenStepParser` must reject.
    let invalid_vectors = [
        ("odd_hex_1", "{ a = <a>; }"),
        ("odd_hex_3", "{ a = <abc>; }"),
        ("mid_byte_ws", "{ a = <d e a d>; }"),
        ("invalid_hex_char", "{ a = <zz>; }"),
        ("comment_in_data", "{ a = <de /* c */ ad>; }"),
        ("unterminated_data", "{ a = <dead; }"),
        ("unquoted_plus", "{ a = foo+bar; }"),
        ("missing_semicolon", "{ a = 1 }"),
        ("double_semicolon", "{ a = 1;; }"),
        ("double_comma", "{ a = (1,,2); }"),
        ("leading_comma", "{ a = (,1); }"),
        ("trailing_tokens", "{ a = 1; } garbage"),
        ("unterminated_comment", "{ a = /* oops"),
        ("unterminated_string", "{ a = \"oops; }"),
        ("unterminated_dict", "{ a = 1;"),
        ("unterminated_array", "{ a = (1, 2; }"),
    ];
    for (name, input) in invalid_vectors {
        let plutil_lint = run_plutil_stdin(&["-lint", "-"], input.as_bytes());
        assert!(
            !plutil_lint.status.success(),
            "expected plutil -lint to reject '{name}', but it succeeded"
        );
        assert!(
            OpenStepParser::new(input).parse_root().is_err(),
            "expected OpenStepParser::new to reject '{name}' just like plutil"
        );
        assert!(
            parse_openstep_pbxproj(input).is_err(),
            "expected parse_openstep_pbxproj to reject '{name}' just like plutil"
        );
    }
}

fn norm_spm_cond(v: Option<&Value>) -> Value {
    let Some(v) = v else {
        return Value::Null;
    };
    if v.is_null() {
        return Value::Null;
    }
    let mut obj = serde_json::Map::new();
    if let Some(p) = v.get("platformNames").and_then(|x| x.as_array())
        && !p.is_empty()
    {
        let mut ps: Vec<String> = p
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
            .collect();
        ps.sort();
        obj.insert(
            "platformNames".into(),
            Value::Array(ps.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(c) = v.get("config").and_then(|x| x.as_str()) {
        obj.insert("config".into(), Value::String(c.to_ascii_lowercase()));
    }
    if let Some(t) = v.get("traits").and_then(|x| x.as_array())
        && !t.is_empty()
    {
        let mut ts: Vec<String> = t
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect();
        ts.sort();
        obj.insert(
            "traits".into(),
            Value::Array(ts.into_iter().map(Value::String).collect()),
        );
    }
    if obj.is_empty() {
        Value::Null
    } else {
        Value::Object(obj)
    }
}

fn run_real_dump_package(pkg_dir: &Path) -> Value {
    let iso = tempfile::tempdir().unwrap();
    let out = Command::new("/usr/bin/xcrun")
        .args(["swift", "package", "--manifest-cache", "none"])
        .arg("--cache-path")
        .arg(iso.path().join("c"))
        .arg("--config-path")
        .arg(iso.path().join("cfg"))
        .arg("--security-path")
        .arg(iso.path().join("sec"))
        .arg("--scratch-path")
        .arg(iso.path().join("s"))
        .arg("--package-path")
        .arg(pkg_dir)
        .arg("dump-package")
        .env_remove("SDKROOT")
        .env_remove("IPHONEOS_DEPLOYMENT_TARGET")
        .env_remove("MACOSX_DEPLOYMENT_TARGET")
        .env_remove("SWIFT_EXEC")
        .env_remove("CC")
        .output()
        .expect("spawn xcrun swift package dump-package (macOS oracle required)");
    assert!(
        out.status.success(),
        "xcrun swift package dump-package failed for {}:\n{}",
        pkg_dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse dump-package JSON")
}

fn assert_declarative_matches_dump_package(label: &str, decl: &Value, dump: &Value) {
    assert_eq!(decl.get("name"), dump.get("name"), "{label}: name");
    assert_eq!(
        decl.get("defaultLocalization").and_then(|v| v.as_str()),
        dump.get("defaultLocalization").and_then(|v| v.as_str()),
        "{label}: defaultLocalization"
    );
    assert_eq!(
        decl.get("cLanguageStandard").and_then(|v| v.as_str()),
        dump.get("cLanguageStandard").and_then(|v| v.as_str()),
        "{label}: cLanguageStandard"
    );
    assert_eq!(
        decl.get("cxxLanguageStandard").and_then(|v| v.as_str()),
        dump.get("cxxLanguageStandard").and_then(|v| v.as_str()),
        "{label}: cxxLanguageStandard"
    );

    // Platforms
    let get_plats = |v: &Value| -> Vec<(String, String)> {
        v.get("platforms")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|p| {
                        (
                            p["platformName"].as_str().unwrap_or("").to_string(),
                            p["version"].as_str().unwrap_or("").to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(get_plats(decl), get_plats(dump), "{label}: platforms");

    // Products (name, targets, AND type!)
    let get_prods = |v: &Value| -> Vec<(String, Vec<String>, Value)> {
        v.get("products")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|p| {
                        (
                            p["name"].as_str().unwrap_or("").to_string(),
                            p["targets"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|t| t.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_default(),
                            p.get("type").cloned().unwrap_or(Value::Null),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(get_prods(decl), get_prods(dump), "{label}: products");

    // Dependencies (kind, identity, resolved path / remote URL, and deprecated alias name)
    let get_deps = |v: &Value| -> Vec<(String, String, String, Option<String>)> {
        v.get("dependencies")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|d| {
                        if let Some(fs_item) = d
                            .get("fileSystem")
                            .and_then(|x| x.as_array())
                            .and_then(|a| a.first())
                        {
                            let id = fs_item["identity"]
                                .as_str()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let raw_p = fs_item["path"].as_str().unwrap_or("");
                            let canon_p = fs::canonicalize(raw_p)
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|_| raw_p.to_string());
                            let alias = fs_item
                                .get("nameForTargetDependencyResolutionOnly")
                                .and_then(|x| x.as_str())
                                .map(String::from);
                            ("fs".into(), id, canon_p, alias)
                        } else if let Some(sc_item) = d
                            .get("sourceControl")
                            .and_then(|x| x.as_array())
                            .and_then(|a| a.first())
                        {
                            let id = sc_item["identity"]
                                .as_str()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let url = sc_item["location"]["remote"][0]["urlString"]
                                .as_str()
                                .unwrap_or("")
                                .to_string();
                            let alias = sc_item
                                .get("nameForTargetDependencyResolutionOnly")
                                .and_then(|x| x.as_str())
                                .map(String::from);
                            ("sc".into(), id, url, alias)
                        } else {
                            ("other".into(), d.to_string(), String::new(), None)
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(get_deps(decl), get_deps(dump), "{label}: dependencies");

    // Targets
    let dtgts = decl["targets"].as_array().unwrap();
    let stgts = dump["targets"].as_array().unwrap();
    assert_eq!(dtgts.len(), stgts.len(), "{label}: target count");
    for (i, (dt, st)) in dtgts.iter().zip(stgts.iter()).enumerate() {
        let tname = st["name"].as_str().unwrap_or("?");
        for field in [
            "name",
            "type",
            "path",
            "url",
            "publicHeadersPath",
            "packageAccess",
            "exclude",
            "sources",
        ] {
            assert_eq!(
                dt.get(field).filter(|v| !v.is_null()),
                st.get(field).filter(|v| !v.is_null()),
                "{label}: target[{i}]({tname}).{field}"
            );
        }

        let norm_deps = |t: &Value| -> Vec<Value> {
            t["dependencies"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|d| {
                            if let Some(a) = d.get("byName").and_then(|x| x.as_array()) {
                                serde_json::json!({ "byName": [a[0], norm_spm_cond(a.get(1))] })
                            } else if let Some(a) = d.get("target").and_then(|x| x.as_array()) {
                                serde_json::json!({ "target": [a[0], norm_spm_cond(a.get(1))] })
                            } else if let Some(a) = d.get("product").and_then(|x| x.as_array()) {
                                serde_json::json!({ "product": [a[0], a[1], norm_spm_cond(a.get(3))] })
                            } else {
                                d.clone()
                            }
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            norm_deps(dt),
            norm_deps(st),
            "{label}: target[{i}]({tname}).dependencies"
        );

        let norm_res = |t: &Value| -> Vec<Value> {
            t["resources"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|r| {
                            let loc = r
                                .get("rule")
                                .and_then(|x| x.get("process"))
                                .and_then(|x| x.get("localization"))
                                .and_then(|x| x.as_str());
                            let kind = if r.get("rule").and_then(|x| x.get("process")).is_some() {
                                "process"
                            } else {
                                "copy"
                            };
                            serde_json::json!({
                                "path": r["path"],
                                "kind": kind,
                                "localization": loc,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            norm_res(dt),
            norm_res(st),
            "{label}: target[{i}]({tname}).resources"
        );

        let norm_settings = |t: &Value| -> Vec<Value> {
            t["settings"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|s| {
                            serde_json::json!({
                                "tool": s["tool"],
                                "kind": s["kind"],
                                "condition": norm_spm_cond(s.get("condition")),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            norm_settings(dt),
            norm_settings(st),
            "{label}: target[{i}]({tname}).settings"
        );
    }
}

#[test]
fn package_swift_declarative_oracle_matches_dump_package_across_swiftpm_corpus() {
    let td = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    fs::create_dir_all(root.join("SiblingKit")).unwrap();

    // 1. Rich Swift 6.0 manifest covering products, platforms, conditional deps, all settings,
    //    resources with localization + trailing slashes, let bindings, string interpolation, UTF-8.
    let pkg_full = root.join("FullPkg");
    fs::create_dir_all(&pkg_full).unwrap();
    let full_manifest = r#"// swift-tools-version: 6.0
import PackageDescription

let tag = "2.1.0"
let binUrl = "https://example.invalid/releases/\(tag)/Blob.xcframework.zip"
let binChecksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
let sharedFlags = ["-DEXTRA_A"]
var extraSwift: [SwiftSetting] = [
    .enableUpcomingFeature("StrictConcurrency"),
    .define("DBG_ONLY", .when(configuration: .debug)),
]
extraSwift += [
    .enableExperimentalFeature("AccessLevelOnImport"),
]
let rustOutDir = "../../target/release/"

let package = Package(
    name: "FullPkg",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v17),
        .macOS("14"),
        .tvOS("16.4"),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "FullAuto", targets: ["CoreLib"]),
        .library(name: "FullDyn", type: .dynamic, targets: ["CoreLib"]),
        .library(name: "FullStat", type: .static, targets: ["CoreLib"]),
        .executable(name: "full-cli", targets: ["FullCLI"]),
    ],
    dependencies: [
        .package(path: "../SiblingKit"),
        .package(url: "https://example.invalid/org/RemoteKit.git", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "CoreLib",
            dependencies: [
                "CShim",
                .product(name: "SiblingCore", package: "SiblingKit", condition: .when(platforms: [.iOS, .macOS])),
                .byName(name: "RemoteKit", condition: .when(platforms: [.iOS])),
                .target(name: "RemoteBlob", condition: .when(platforms: [.iOS])),
            ],
            path: "Sources/Core",
            exclude: ["README.md", "Docs/"],
            sources: ["Entry.swift", "Sub/"],
            resources: [
                .process("Templates/", localization: .default),
                .process("BaseAssets", localization: .base),
                .copy("RawFiles/"),
            ],
            cSettings: [
                .define("C_BARE"),
                .define("C_VAL", to: "42"),
                .define("C_EMPTY", to: ""),
                .define("C_NIL", to: nil),
                .headerSearchPath("internal"),
                .unsafeFlags(sharedFlags),
            ],
            cxxSettings: [
                .define("CXX_ENABLED", to: "1"),
            ],
            swiftSettings: extraSwift + [
                .swiftLanguageMode(.v5),
                .interoperabilityMode(.Cxx),
                .unsafeFlags(["-Xfrontend", "-warn-concurrency"]),
            ],
            linkerSettings: [
                .linkedFramework("Accelerate", .when(platforms: [.iOS, .macOS])),
                .linkedLibrary("z"),
                .unsafeFlags(["-L\(rustOutDir)"], .when(configuration: .release)),
            ]
        ),
        .target(
            name: "CShim",
            publicHeadersPath: "include"
        ),
        .executableTarget(
            name: "FullCLI",
            dependencies: ["CoreLib"]
        ),
        .binaryTarget(
            name: "RemoteBlob",
            url: binUrl,
            checksum: binChecksum
        ),
        .systemLibrary(
            name: "SysZ",
            pkgConfig: "zlib"
        ),
        .testTarget(
            name: "CoreLibTests",
            dependencies: ["CoreLib"]
        ),
    ],
    cLanguageStandard: .gnu11,
    cxxLanguageStandard: .gnucxx20
)
"#;
    fs::write(pkg_full.join("Package.swift"), full_manifest).unwrap();

    // 2. Swift 5.5 nested package with `.package(name: ..., path: "..")` and `.iso9899_1999` / `.cxx14`
    let pkg_nested = root.join("SiblingKit/SubPkg");
    fs::create_dir_all(&pkg_nested).unwrap();
    let nested_manifest = r#"// swift-tools-version: 5.5
import PackageDescription

let package = Package(
    name: "SubPkg",
    platforms: [.macOS(.v10_15), .iOS(.v13)],
    products: [
        .library(name: "SubPkg", targets: ["SubPkg"]),
    ],
    dependencies: [
        .package(name: "DeprecatedAlias", path: ".."),
        .package(name: "RemoteAlias", url: "https://example.invalid/acme/ActualRepo.git", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "SubPkg",
            dependencies: [
                .product(name: "SiblingCore", package: "DeprecatedAlias"),
                .product(name: "Actual", package: "RemoteAlias"),
            ]
        ),
    ],
    cLanguageStandard: .iso9899_1999,
    cxxLanguageStandard: .cxx14
)
"#;
    fs::write(pkg_nested.join("Package.swift"), nested_manifest).unwrap();

    // 3. String literal containing Swift keywords (`for`, `switch`) + UTF-8 chars (must NOT false-fallback or mojibake)
    let pkg_utf8 = root.join("Utf8Pkg");
    fs::create_dir_all(&pkg_utf8).unwrap();
    let utf8_manifest = r#"// swift-tools-version: 5.8
import PackageDescription

let package = Package(
    name: "Helpers for Café",
    products: [.library(name: "Helpers for Café", targets: ["Core"])],
    targets: [
        .target(
            name: "Core",
            exclude: ["Notes for switch.md"]
        ),
    ]
)
"#;
    fs::write(pkg_utf8.join("Package.swift"), utf8_manifest).unwrap();

    // Run real `dump-package` in parallel across the 3 declarative fixtures.
    let cases = [
        ("full_swift6", pkg_full, full_manifest),
        ("nested_swift55_alias", pkg_nested, nested_manifest),
        ("utf8_keyword_strings_58", pkg_utf8, utf8_manifest),
    ];
    let dumps: Vec<Value> = std::thread::scope(|s| {
        let handles: Vec<_> = cases
            .iter()
            .map(|(_, dir, _)| s.spawn(|| run_real_dump_package(dir)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for ((label, dir, raw), dump) in cases.iter().zip(dumps.iter()) {
        let decl = try_parse_declarative_package_swift(raw, dir)
            .unwrap_or_else(|| panic!("declarative parser unexpectedly declined '{label}'"));
        assert_declarative_matches_dump_package(label, &decl, dump);
    }

    // 4. Imperative manifests MUST fail closed (`None`) instead of silently dropping targets/deps/settings!
    let pkg_imp = root.join("ImperativePkg");
    fs::create_dir_all(&pkg_imp).unwrap();
    let imperative_manifest = r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ImperativePkg",
    products: [.library(name: "ImperativePkg", targets: ["Base"])],
    targets: [.target(name: "Base")]
)
package.targets.append(.target(name: "AppendedTarget"))
"#;
    fs::write(pkg_imp.join("Package.swift"), imperative_manifest).unwrap();
    assert!(
        try_parse_declarative_package_swift(imperative_manifest, &pkg_imp).is_none(),
        "post-init package.targets.append must fail closed to dump-package"
    );
    let imp_dump = run_real_dump_package(&pkg_imp);
    assert_eq!(
        imp_dump["targets"].as_array().unwrap().len(),
        2,
        "real dump-package confirms imperative manifest produces 2 targets"
    );
}

fn run_xcodebuild_show_settings(proj: &Path, config: &str, sdk: &str) -> BTreeMap<String, String> {
    let out = Command::new("xcodebuild")
        .args(["-showBuildSettings", "-json", "-project"])
        .arg(proj)
        .args([
            "-target",
            "OracleApp",
            "-configuration",
            config,
            "-sdk",
            sdk,
        ])
        .current_dir(proj.parent().unwrap())
        .output()
        .expect("spawn xcodebuild -showBuildSettings (macOS oracle required)");
    assert!(
        out.status.success(),
        "xcodebuild -showBuildSettings failed ({config}/{sdk}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: Value = serde_json::from_str(&stdout[stdout.find('[').expect("JSON array")..])
        .expect("parse xcodebuild JSON");
    json[0]["buildSettings"]
        .as_object()
        .expect("buildSettings object")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
        .collect()
}

fn norm_setting(key: &str, v: Option<&str>) -> Option<String> {
    let v = v?.split_whitespace().collect::<Vec<_>>().join(" ");
    if v.is_empty() {
        return None;
    }
    if key == "SDKROOT" && v.ends_with(".sdk") {
        let base = v.rsplit('/').next().unwrap_or(&v).trim_end_matches(".sdk");
        return Some(
            base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
                .to_lowercase(),
        );
    }
    if v.starts_with('/')
        && let Ok(real) = fs::canonicalize(&v)
    {
        return Some(real.display().to_string());
    }
    Some(v)
}

#[test]
fn xcconfig_differential_oracle_matches_xcodebuild_show_build_settings() {
    let td = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let cfg_dir = root.join("Configs");
    fs::create_dir_all(cfg_dir.join("Sub")).unwrap();

    // Diamond + optional + required includes + BOM + backslash continuations + URL `$()` escape
    // + modifiers (`:dir`, `:file`, `:base`, `:suffix`, `:standardizepath`, `:quote`, `:default=`,
    // `:lower`, `:upper`, `:rfc1034identifier`, `:c99extidentifier`, `:identifier`, nested `$(A_$(B))`).
    fs::write(
        cfg_dir.join("Sub/Leaf.xcconfig"),
        "DIAMOND_ACC = $(inherited) leaf\n",
    )
    .unwrap();
    fs::write(
        cfg_dir.join("Base.xcconfig"),
        "\u{FEFF}// Base shared xcconfig\n\
         #include \"Sub/Leaf.xcconfig\"\n\
         #include? \"Sub/OptionalMissing.xcconfig\"\n\
         URL_ESCAPED = https:/$()/api.xcloom.invalid/v2 // trailing comment\n\
         CONT_TRAIL_SPACE = -DFIRST \\   \n\
             -DSECOND \\ // comment after slash\n\
             -DTHIRD\n\
         CONT_DOUBLE_BS = foo \\\\\n\
         bar\n\
         OTHER_SWIFT_FLAGS = -DBASE\n\
         OTHER_SWIFT_FLAGS[sdk=iphoneos*] = $(inherited) -DIOS_DEV\n\
         OTHER_SWIFT_FLAGS[sdk=iphonesimulator*] = $(inherited) -DIOS_SIM\n\
         OTHER_SWIFT_FLAGS[config=Debug] = $(inherited) -DCFG_DBG\n\
         OTHER_SWIFT_FLAGS[config=Release] = $(inherited) -DCFG_REL\n\
         OTHER_SWIFT_FLAGS[sdk=iphonesimulator*][config=Release] = $(inherited) -DSIM_REL\n\
         BRACED_ACC = one\n\
         BRACED_ACC = ${inherited} two\n\
         SELF_ACC = s0\n\
         SELF_ACC = $(SELF_ACC) s1\n\
         NEST_SEL = prod\n\
         NEST_SEL[sdk=iphonesimulator*] = sim\n\
         NEST_VAL_prod = https:/$()/prod.xcloom.invalid\n\
         NEST_VAL_sim = https:/$()/sim.xcloom.invalid\n\
         RESOLVED_ENDPOINT = $(NEST_VAL_$(NEST_SEL))/api\n\
         EMPTY_S =\n\
         DOTFILE = .gitignore\n\
         HID_FILE = /a/b/.hidden.txt\n\
         ABS_P = /a/./b/../c//d/\n\
         REL_P = ../a/./b/..\n\
         MOD_EMPTY_DIR = $(EMPTY_S:dir)\n\
         MOD_EMPTY_STD = $(EMPTY_S:standardizepath)\n\
         MOD_DOT_BASE = $(DOTFILE:base)\n\
         MOD_DOT_SUF = $(DOTFILE:suffix)\n\
         MOD_HID_BASE = $(HID_FILE:base)\n\
         MOD_HID_SUF = $(HID_FILE:suffix)\n\
         MOD_ABS_STD = $(ABS_P:standardizepath)\n\
         MOD_REL_STD = $(REL_P:standardizepath)\n\
         MOD_DEF_CHAIN = $(UNSET_FOO:default=:default=Fallback Name:lower:rfc1034identifier)\n\
         MOD_QUOTE_IN = a b\tc\"d'e$f\\g\n\
         MOD_QUOTE_OUT = $(MOD_QUOTE_IN:quote)\n\
         RAW_ID = 99 Demo App!v1\n\
         MOD_RFC = $(RAW_ID:rfc1034identifier)\n\
         MOD_C99 = $(RAW_ID:c99extidentifier)\n\
         MOD_IDENT = $(RAW_ID:identifier)\n\
         MOD_UP = $(RAW_ID:upper)\n\
         MOD_LO = $(RAW_ID:lower)\n",
    )
    .unwrap();

    fs::write(
        cfg_dir.join("Target.xcconfig"),
        "#include \"Sub/Leaf.xcconfig\"\n\
         DIAMOND_ACC = $(inherited) target\n\
         OTHER_SWIFT_FLAGS = $(inherited) -DTARGET_XC\n\
         BUNDLE_FROM_XC = io.xcloom.$(PRODUCT_NAME:lower:rfc1034identifier)\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		FBASE = {isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = Base.xcconfig; sourceTree = "<group>"; };
		FTGT = {isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = Target.xcconfig; sourceTree = "<group>"; };
		CFGG = {isa = PBXGroup; children = (FBASE, FTGT); path = Configs; sourceTree = "<group>"; };
		MAING = {isa = PBXGroup; children = (CFGG); sourceTree = "<group>"; };
		SRCPH = {isa = PBXSourcesBuildPhase; files = (); };
		PDBG = {isa = XCBuildConfiguration; baseConfigurationReference = FBASE; buildSettings = {
			SDKROOT = iphoneos;
			OTHER_SWIFT_FLAGS = "$(inherited) -DPROJ_PBX";
			"PBX_ORDER" = base;
			"PBX_ORDER[sdk=*]" = "$(inherited) star";
			"PBX_ORDER[sdk=iphoneos*]" = "$(inherited) dev";
			"PBX_ORDER[sdk=iphonesimulator*]" = "$(inherited) sim";
			"PBX_ORDER[config=Debug]" = "$(inherited) dbg";
			"PBX_ORDER[config=Release]" = "$(inherited) rel";
		}; name = Debug; };
		PREL = {isa = XCBuildConfiguration; baseConfigurationReference = FBASE; buildSettings = {
			SDKROOT = iphoneos;
			OTHER_SWIFT_FLAGS = "$(inherited) -DPROJ_PBX";
			"PBX_ORDER" = base;
			"PBX_ORDER[sdk=*]" = "$(inherited) star";
			"PBX_ORDER[sdk=iphoneos*]" = "$(inherited) dev";
			"PBX_ORDER[sdk=iphonesimulator*]" = "$(inherited) sim";
			"PBX_ORDER[config=Debug]" = "$(inherited) dbg";
			"PBX_ORDER[config=Release]" = "$(inherited) rel";
		}; name = Release; };
		TDBG = {isa = XCBuildConfiguration; baseConfigurationReference = FTGT; buildSettings = {
			PRODUCT_NAME = "Oracle App";
			OTHER_SWIFT_FLAGS = "$(inherited) -DTGT_PBX";
			"OTHER_SWIFT_FLAGS[sdk=iphoneos*]" = "$(inherited) -DTGT_DEV";
		}; name = Debug; };
		TREL = {isa = XCBuildConfiguration; baseConfigurationReference = FTGT; buildSettings = {
			PRODUCT_NAME = "Oracle App";
			OTHER_SWIFT_FLAGS = "$(inherited) -DTGT_PBX";
			"OTHER_SWIFT_FLAGS[sdk=iphonesimulator*]" = "$(inherited) -DTGT_SIM";
		}; name = Release; };
		PCL = {isa = XCConfigurationList; buildConfigurations = (PDBG, PREL); defaultConfigurationName = Debug; };
		TCL = {isa = XCConfigurationList; buildConfigurations = (TDBG, TREL); defaultConfigurationName = Debug; };
		TGT = {isa = PBXNativeTarget; buildConfigurationList = TCL; buildPhases = (SRCPH); name = OracleApp; productName = OracleApp; productType = "com.apple.product-type.application"; };
		PRJ = {isa = PBXProject; buildConfigurationList = PCL; mainGroup = MAING; targets = (TGT); };
	};
	rootObject = PRJ;
}
"#;
    let proj: PathBuf = root.join("OracleApp.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("project.pbxproj"), pbx).unwrap();

    let checked_keys: BTreeSet<&str> = [
        "DIAMOND_ACC",
        "URL_ESCAPED",
        "CONT_TRAIL_SPACE",
        "CONT_DOUBLE_BS",
        "OTHER_SWIFT_FLAGS",
        "PBX_ORDER",
        "BRACED_ACC",
        "SELF_ACC",
        "RESOLVED_ENDPOINT",
        "MOD_EMPTY_DIR",
        "MOD_EMPTY_STD",
        "MOD_DOT_BASE",
        "MOD_DOT_SUF",
        "MOD_HID_BASE",
        "MOD_HID_SUF",
        "MOD_ABS_STD",
        "MOD_REL_STD",
        "MOD_DEF_CHAIN",
        "MOD_QUOTE_OUT",
        "MOD_RFC",
        "MOD_C99",
        "MOD_IDENT",
        "MOD_UP",
        "MOD_LO",
        "BUNDLE_FROM_XC",
        "PRODUCT_NAME",
        "PRODUCT_MODULE_NAME",
    ]
    .into_iter()
    .collect();

    let matrix = [
        ("Debug", "iphoneos", ApplePlatform::Ios),
        ("Release", "iphonesimulator", ApplePlatform::IosSimulator),
    ];

    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = matrix
            .iter()
            .map(|&(cfg, sdk, plat)| {
                let proj = &proj;
                s.spawn(move || {
                    let sdk_ver_out = Command::new("/usr/bin/xcrun")
                        .args(["--sdk", sdk, "--show-sdk-version"])
                        .output()
                        .expect("xcrun --show-sdk-version");
                    assert!(sdk_ver_out.status.success());
                    let sdk_ver = String::from_utf8_lossy(&sdk_ver_out.stdout)
                        .trim()
                        .to_string();
                    let xcode = run_xcodebuild_show_settings(proj, cfg, sdk);
                    let parsed =
                        PbxProject::parse_xcodeproj_for_platform(proj, cfg, plat, Some(&sdk_ver))
                            .expect("parse_xcodeproj_for_platform");
                    (cfg, sdk, xcode, parsed.targets[0].build_settings.clone())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for (cfg, sdk, xcode, ours) in results {
        let mut diffs = Vec::new();
        for &k in &checked_keys {
            let a = norm_setting(k, xcode.get(k).map(String::as_str));
            let x = norm_setting(k, ours.get(k).map(String::as_str));
            if a != x {
                diffs.push(format!("{k}: xcodebuild={a:?} xcloom={x:?}"));
            }
        }
        assert!(
            diffs.is_empty(),
            "{cfg}/{sdk}: {} xcconfig divergence(s) vs xcodebuild:\n{}",
            diffs.len(),
            diffs.join("\n")
        );
    }
}
