//! Read product-type records from an installed Xcode's specification files and render the
//! checked-in snapshot.

use super::MODELED_SPEC_KEYS;
use crate::pbxproj_build::{OpenStepParser, PbxValueRef};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// A product-type record read from an installed Xcode (owned counterpart of
/// [`super::SpecRecord`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRecord {
    pub identifier: String,
    pub domain: String,
    pub based_on: Option<String>,
    pub props: Vec<(String, String)>,
    pub entitlements: Vec<String>,
    pub info_plist_additions: Vec<(String, String)>,
}

/// Directory holding XCBuild's specification files for the Xcode at `developer_dir`
/// (`.../Xcode.app/Contents/Developer`).
pub fn spec_root(developer_dir: &Path) -> PathBuf {
    developer_dir
        .parent()
        .unwrap_or(developer_dir)
        .join("SharedFrameworks/XCBuild.framework")
}

/// Every `Type = ProductType` record under `root` (searched recursively for `*.xcspec`), sorted by
/// identifier then domain. Files that do not parse are an error: a silent skip would hide drift.
pub fn read_product_records(root: &Path) -> Result<Vec<ParsedRecord>> {
    let mut files = Vec::new();
    collect_xcspec_files(root, &mut files)?;
    files.sort();
    let mut out = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        let root = OpenStepParser::new(&text)
            .parse_root_ref()
            .with_context(|| format!("parsing {}", f.display()))?;
        let items: Vec<&PbxValueRef<'_>> = match &root {
            PbxValueRef::Array(a) => a.iter().collect(),
            other => vec![other],
        };
        for item in items {
            if item.get_str("Type") != Some("ProductType") {
                continue;
            }
            let Some(identifier) = item.get_str("Identifier") else {
                continue;
            };
            let dict = item.as_dict().expect("checked by get_str");
            let props = dict
                .get("DefaultBuildProperties")
                .and_then(PbxValueRef::as_dict)
                .map(|d| {
                    MODELED_SPEC_KEYS
                        .iter()
                        .filter_map(|k| d.get(k).map(|v| ((*k).to_string(), flatten(v))))
                        .collect()
                })
                .unwrap_or_default();
            let entitlements = dict
                .get("DefaultEntitlements")
                .and_then(PbxValueRef::as_dict)
                .map(|d| {
                    d.iter_sorted()
                        .into_iter()
                        .filter(|(_, v)| v.as_str() == Some("YES"))
                        .map(|(k, _)| k.to_string())
                        .collect()
                })
                .unwrap_or_default();
            let info_plist_additions = dict
                .get("InfoPlistAdditions")
                .and_then(PbxValueRef::as_dict)
                .map(|d| {
                    d.iter_sorted()
                        .into_iter()
                        .filter_map(|(k, v)| v.as_str().map(|v| (k.to_string(), v.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            out.push(ParsedRecord {
                identifier: identifier.to_string(),
                domain: item.get_str("_Domain").unwrap_or("").to_string(),
                based_on: item.get_str("BasedOn").map(str::to_string),
                props,
                entitlements,
                info_plist_additions,
            });
        }
    }
    out.sort_by(|a, b| (&a.identifier, &a.domain).cmp(&(&b.identifier, &b.domain)));
    Ok(out)
}

fn flatten(v: &PbxValueRef<'_>) -> String {
    match v {
        PbxValueRef::String(s) => s.as_ref().to_string(),
        PbxValueRef::Array(a) => a.iter().map(flatten).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

fn collect_xcspec_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for ent in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let ent = ent?;
        let p = ent.path();
        let ft = ent.file_type()?;
        if ft.is_dir() {
            collect_xcspec_files(&p, out)?;
        } else if ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("xcspec") {
            out.push(p);
        }
    }
    Ok(())
}

/// Rust source of `snapshot.rs` for `records` read from Xcode build `xcode_build`.
pub fn render_snapshot(records: &[ParsedRecord], xcode_build: &str) -> String {
    let q = |s: &str| format!("{s:?}");
    let mut s = String::new();
    s.push_str("//! Generated from Xcode's product-type specifications (Apache-2.0, SwiftBuild/XCBuild).\n");
    s.push_str("//! Do not edit: regenerate with\n");
    s.push_str(
        "//! `XCLOOM_REGEN_PRODUCT_SPEC=1 cargo test -p xcloom-direct --lib product_spec`.\n\n",
    );
    s.push_str("use super::SpecRecord;\n\n");
    s.push_str(&format!(
        "/// Xcode build the snapshot was taken from.\npub const SNAPSHOT_XCODE_BUILD: &str = {};\n\n",
        q(xcode_build)
    ));
    s.push_str("pub const RECORDS: &[SpecRecord] = &[\n");
    for r in records {
        s.push_str("    SpecRecord {\n");
        s.push_str(&format!("        identifier: {},\n", q(&r.identifier)));
        s.push_str(&format!("        domain: {},\n", q(&r.domain)));
        match &r.based_on {
            Some(b) => s.push_str(&format!("        based_on: Some({}),\n", q(b))),
            None => s.push_str("        based_on: None,\n"),
        }
        s.push_str("        props: &[");
        for (k, v) in &r.props {
            s.push_str(&format!("({}, {}), ", q(k), q(v)));
        }
        s.push_str("],\n        entitlements: &[");
        for e in &r.entitlements {
            s.push_str(&format!("{}, ", q(e)));
        }
        s.push_str("],\n        info_plist_additions: &[");
        for (k, v) in &r.info_plist_additions {
            s.push_str(&format!("({}, {}), ", q(k), q(v)));
        }
        s.push_str("],\n    },\n");
    }
    s.push_str("];\n");
    s
}

/// One build option of a compiler or linker specification that changes a command line
/// (`CommandLineArgs`, `CommandLineFlag`, `CommandLinePrefixFlag` or `AdditionalLinkerArgs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToolOption {
    pub name: String,
    /// `DefaultValue` as written (may be a `$(...)` expression); empty when absent.
    pub default: String,
    pub tool: String,
}

/// Spec files whose options the Direct engine's compile and link steps correspond to.
pub const TOOL_SPEC_FILES: &[&str] = &[
    "Swift.xcspec",
    "Clang.xcspec",
    "Ld.xcspec",
    "Libtool.xcspec",
];

/// Command-line options from [`TOOL_SPEC_FILES`] under `root`, sorted by name (first definition
/// wins when two tools declare the same name).
pub fn read_tool_options(root: &Path) -> Result<Vec<ParsedToolOption>> {
    let mut files = Vec::new();
    collect_xcspec_files(root, &mut files)?;
    files.sort();
    let mut out: Vec<ParsedToolOption> = Vec::new();
    for want in TOOL_SPEC_FILES {
        let Some(f) = files
            .iter()
            .find(|f| f.file_name().and_then(|n| n.to_str()) == Some(*want))
        else {
            anyhow::bail!("{want} not found under {}", root.display());
        };
        let text = fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        let parsed = OpenStepParser::new(&text)
            .parse_root_ref()
            .with_context(|| format!("parsing {}", f.display()))?;
        let items: Vec<&PbxValueRef<'_>> = match &parsed {
            PbxValueRef::Array(a) => a.iter().collect(),
            other => vec![other],
        };
        let tool = want.trim_end_matches(".xcspec").to_string();
        for item in items {
            for opt in item.get_array("Options").unwrap_or(&[]) {
                let Some(d) = opt.as_dict() else { continue };
                let Some(name) = opt.get_str("Name") else {
                    continue;
                };
                let affects_command_line = [
                    "CommandLineArgs",
                    "CommandLineFlag",
                    "CommandLinePrefixFlag",
                    "AdditionalLinkerArgs",
                ]
                .iter()
                .any(|k| d.contains_key(k));
                if !affects_command_line || out.iter().any(|o| o.name == name) {
                    continue;
                }
                out.push(ParsedToolOption {
                    name: name.to_string(),
                    default: d.get("DefaultValue").map(flatten).unwrap_or_default(),
                    tool: tool.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Rust source of `tool_options.rs` for `options` read from Xcode build `xcode_build`.
pub fn render_tool_options(options: &[ParsedToolOption], xcode_build: &str) -> String {
    let mut s = String::new();
    s.push_str("//! Generated from Xcode's compiler and linker specifications (Apache-2.0, SwiftBuild/XCBuild).\n");
    s.push_str("//! Do not edit: regenerate with\n");
    s.push_str(
        "//! `XCLOOM_REGEN_PRODUCT_SPEC=1 cargo test -p xcloom-direct --lib product_spec`.\n\n",
    );
    s.push_str(&format!(
        "/// Xcode build the options were read from.\npub const TOOL_OPTIONS_XCODE_BUILD: &str = {xcode_build:?};\n\n"
    ));
    s.push_str("/// `(name, DefaultValue, tool)` of every option that changes a command line.\n");
    s.push_str("pub const TOOL_OPTIONS: &[(&str, &str, &str)] = &[\n");
    for o in options {
        s.push_str(&format!(
            "    ({:?}, {:?}, {:?}),\n",
            o.name, o.default, o.tool
        ));
    }
    s.push_str("];\n");
    s
}
