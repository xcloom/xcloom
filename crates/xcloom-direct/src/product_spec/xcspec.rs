//! Read product-type records from an installed Xcode's specification files and render the
//! checked-in snapshot.

use super::MODELED_SPEC_KEYS;
use crate::pbxproj_build::{OpenStepParser, PbxDictRef, PbxValueRef};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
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

/// Directory holding SwiftBuild/XCBuild specification files for the Xcode at `developer_dir`
/// (`.../Xcode.app/Contents/Developer`).
///
/// Prefers `SwiftBuild.framework`'s `XCBSpecifications.ideplugin` (single canonical copy without
/// sibling-plugin duplicates), falling back to `XCBuild.framework` and finally to
/// `SwiftBuild.framework` itself for SwiftBuild-only Xcodes whose specifications live only in
/// split platform plugins.
pub fn spec_root(developer_dir: &Path) -> PathBuf {
    let shared = developer_dir
        .parent()
        .unwrap_or(developer_dir)
        .join("SharedFrameworks");
    let swb_ideplugin = shared.join(
        "SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/XCBSpecifications.ideplugin",
    );
    if swb_ideplugin.is_dir() {
        return swb_ideplugin;
    }
    let xcb = shared.join("XCBuild.framework");
    if xcb.is_dir() {
        return xcb;
    }
    shared.join("SwiftBuild.framework")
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

pub(crate) fn collect_xcspec_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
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

/// Length in lowercase hex characters of [`ParsedToolOption::rule_hash`] (64 bits of SHA-256).
pub const RULE_HASH_HEX_LEN: usize = 16;

/// One build option of a compiler, linker, asset-catalog or Metal specification that changes a
/// command line or tool environment (`CommandLineArgs`, `CommandLineFlag`,
/// `CommandLinePrefixFlag`, `AdditionalLinkerArgs` or `SetValueInEnvironmentVariable`, either
/// directly on the option or on a `Values` entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToolOption {
    pub name: String,
    /// `DefaultValue` as written (may be a `$(...)` expression); empty when absent.
    pub default: String,
    pub tool: String,
    /// First [`RULE_HASH_HEX_LEN`] lowercase hex characters of the SHA-256 over the option's
    /// canonical semantic rule closure across all definitions in [`TOOL_SPEC_FILES`], including
    /// each enclosing spec block's `Identifier` and the transitive closure of referenced
    /// non-command-line helper options.
    pub rule_hash: String,
    /// `Condition` expressions across all command-line-affecting definitions of this option.
    /// Empty when ANY definition has no valid `Condition` string (unconditionally active);
    /// otherwise sorted and deduplicated, so the option is inactive only when EVERY condition in
    /// this list evaluates to `false`.
    pub conditions: Vec<String>,
}

/// One compiler, linker or tool specification block header (everything on the spec block outside
/// `Options` and cosmetic UI/display metadata, plus the transitive closure of non-command-line
/// helper options referenced by those header fields such as `CommandLine`, `ExecPath`,
/// `SourceFileOption`, `OverridingProperties`, and `EnvironmentVariables`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSpecBlock {
    pub tool: String,
    pub identifier: String,
    /// `_Domain` on the specification block; empty when unnamed.
    pub domain: String,
    pub header_hash: String,
}

/// Owned semantic value parsed from an Xcode `.xcspec` dictionary with cosmetic UI metadata
/// (`Basic`, `Category`, `Description`, `DisplayName`, `DisplayValues`, `UIType`) already
/// stripped. Preserves `CommandLineArgs`, `CommandLineFlag`, `CommandLinePrefixFlag`,
/// `CommandLineCondition`, `AdditionalLinkerArgs`, `AppearsAfter`, `Condition`, `FileTypes`,
/// `Architectures`, `Values`, `DefaultValue`, `SetValueInEnvironmentVariable`, and `Type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v")]
pub enum SpecValue {
    String(String),
    Data(Vec<u8>),
    Array(Vec<SpecValue>),
    Dict(BTreeMap<String, SpecValue>),
}

impl SpecValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[SpecValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<String, SpecValue>> {
        match self {
            Self::Dict(map) => Some(map),
            _ => None,
        }
    }
}

/// Flatten a [`SpecValue`] into the same string representation as [`flatten`].
pub(crate) fn flatten_spec_value(v: &SpecValue) -> String {
    match v {
        SpecValue::String(s) => s.clone(),
        SpecValue::Array(a) => a
            .iter()
            .map(flatten_spec_value)
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

/// One preserved semantic option definition (cosmetic UI prose stripped) together with its
/// enclosing tool/source, specification block identifier, domain, and declaration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOptionDef {
    pub source: String,
    pub block_id: String,
    pub domain: String,
    #[serde(default)]
    pub spec_order: u32,
    pub dict: BTreeMap<String, SpecValue>,
}

/// One command-line-affecting option entry stored in [`ParsedRuleStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOptionEntry {
    pub default: String,
    pub tool: String,
    pub rule_hash: String,
    #[serde(default)]
    pub conditions: Vec<String>,
    pub defs: Vec<StoredOptionDef>,
}

impl StoredOptionEntry {
    /// Primary definition dictionary (`defs[0]`).
    pub fn primary_dict(&self) -> Option<&BTreeMap<String, SpecValue>> {
        self.defs.first().map(|d| &d.dict)
    }

    /// Declared Xcode option `Type` (`Boolean`, `Enumeration`, `String`, `StringList`, `Path`,
    /// `PathList`, etc.) from the primary definition. Preserved for Layer A evaluation and B-5
    /// `--redact-report`.
    pub fn option_type(&self) -> Option<&str> {
        self.primary_dict()?.get("Type")?.as_str()
    }

    /// Declared `AppearsAfter` ordering constraint from the primary definition.
    pub fn appears_after(&self) -> Option<&str> {
        self.primary_dict()?.get("AppearsAfter")?.as_str()
    }

    /// Declared `CommandLineCondition` expression from the primary definition, if any.
    pub fn command_line_condition(&self) -> Option<&str> {
        self.primary_dict()?.get("CommandLineCondition")?.as_str()
    }
}

/// One preserved semantic spec-block header (cosmetic block keys + `Options`/`Properties`
/// stripped) together with its enclosing tool, identifier, domain, and canonical SHA-256
/// `header_hash`, stored in [`ParsedRuleStore`] so disk-cache reloads self-verify
/// `spec_block_drift` identically to option `rule_hash` drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSpecBlock {
    pub tool: String,
    pub identifier: String,
    pub domain: String,
    pub header_hash: String,
    pub dict: BTreeMap<String, SpecValue>,
}

/// Preserved semantic rule bodies for every command-line-affecting option and spec-block header
/// parsed from [`TOOL_SPEC_FILES`], plus the referenced helper and external-default option
/// definitions required to recompute and self-verify every option's `rule_hash` and every block's
/// `header_hash`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRuleStore {
    pub options: BTreeMap<String, StoredOptionEntry>,
    #[serde(default)]
    pub blocks: Vec<StoredSpecBlock>,
    pub helpers: BTreeMap<String, Vec<StoredOptionDef>>,
    pub externals: BTreeMap<String, Vec<StoredOptionDef>>,
}

impl ParsedRuleStore {
    /// Recompute [`ParsedToolOption`] rows from the stored rule bodies and helper/external
    /// closures. Returns `None` if ANY stored entry fails internal integrity checks (empty defs,
    /// mismatched tool/default, or mismatched recomputed `rule_hash`).
    pub fn recompute_and_verify_options(&self) -> Option<Vec<ParsedToolOption>> {
        let mut out = Vec::with_capacity(self.options.len());
        for (name, entry) in &self.options {
            let first = entry.defs.first()?;
            if first.source != entry.tool {
                return None;
            }
            let recomputed_default = first
                .dict
                .get("DefaultValue")
                .map(flatten_spec_value)
                .unwrap_or_default();
            if recomputed_default != entry.default {
                return None;
            }
            let (recomputed_hash, _, _) =
                compute_rule_closure_hash_stored(name, &entry.defs, &self.helpers, &self.externals);
            if recomputed_hash != entry.rule_hash {
                return None;
            }
            out.push(ParsedToolOption {
                name: name.clone(),
                default: recomputed_default,
                tool: first.source.clone(),
                rule_hash: recomputed_hash,
                conditions: entry.conditions.clone(),
            });
        }
        Some(out)
    }

    /// Recompute [`ParsedSpecBlock`] rows from the stored spec-block header dictionaries and
    /// helper/external closures. Returns `None` if ANY block fails internal integrity checks
    /// (duplicate `(tool, identifier, domain)` or mismatched recomputed `header_hash`).
    pub fn recompute_and_verify_blocks(&self) -> Option<Vec<ParsedSpecBlock>> {
        let mut seen: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
        let mut out = Vec::with_capacity(self.blocks.len());
        for block in &self.blocks {
            if !seen.insert((&block.tool, &block.identifier, &block.domain)) {
                return None;
            }
            let (recomputed_hash, _, _) = compute_block_header_hash_stored(
                &block.tool,
                &block.dict,
                &self.helpers,
                &self.externals,
            );
            if recomputed_hash != block.header_hash {
                return None;
            }
            out.push(ParsedSpecBlock {
                tool: block.tool.clone(),
                identifier: block.identifier.clone(),
                domain: block.domain.clone(),
                header_hash: recomputed_hash,
            });
        }
        out.sort_by(|a, b| {
            (&a.tool, &a.identifier, &a.domain).cmp(&(&b.tool, &b.identifier, &b.domain))
        });
        Some(out)
    }
}

/// Hash-certified option rules whose canonical SHA-256 rule closures have been recomputed and
/// verified against the compiled-in static [`super::tool_options::TOOL_OPTIONS`] table.
///
/// Only options matching the static certified `(default, tool, rule_hash)` are admitted, so an
/// uncertified or tampered rule body can never emit compiler or tool flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedRuleSet {
    pub xcode_build: String,
    pub options: BTreeMap<String, StoredOptionEntry>,
    pub helpers: BTreeMap<String, Vec<StoredOptionDef>>,
    pub externals: BTreeMap<String, Vec<StoredOptionDef>>,
}

impl CertifiedRuleSet {
    /// Build a [`CertifiedRuleSet`] from `store`, recomputing EVERY option's canonical SHA-256
    /// rule hash and admitting ONLY options that match `table`
    /// (`(name, default, tool, rule_hash, conditions)`).
    pub fn from_verified_against(
        xcode_build: String,
        store: &ParsedRuleStore,
        table: &[(&str, &str, &str, &str, &[&str])],
    ) -> Self {
        let static_by_name: BTreeMap<&str, (&str, &str, &str)> = table
            .iter()
            .map(|(n, d, t, r, _)| (*n, (*d, *t, *r)))
            .collect();
        let mut certified = BTreeMap::new();
        let mut needed_helpers = BTreeSet::new();
        let mut needed_externals = BTreeSet::new();
        for (name, entry) in &store.options {
            let Some(&(s_default, s_tool, s_hash)) = static_by_name.get(name.as_str()) else {
                continue;
            };
            let Some(first) = entry.defs.first() else {
                continue;
            };
            if first.source != s_tool {
                continue;
            }
            let recomputed_default = first
                .dict
                .get("DefaultValue")
                .map(flatten_spec_value)
                .unwrap_or_default();
            if recomputed_default != s_default {
                continue;
            }
            let (recomputed_hash, mh, me) = compute_rule_closure_hash_stored(
                name,
                &entry.defs,
                &store.helpers,
                &store.externals,
            );
            if recomputed_hash != s_hash {
                continue;
            }
            needed_helpers.extend(mh);
            needed_externals.extend(me);
            certified.insert(name.clone(), entry.clone());
        }
        let helpers = store
            .helpers
            .iter()
            .filter(|(k, _)| needed_helpers.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let externals = store
            .externals
            .iter()
            .filter(|(k, _)| needed_externals.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Self {
            xcode_build,
            options: certified,
            helpers,
            externals,
        }
    }

    /// Build a [`CertifiedRuleSet`] verified against the compiled-in
    /// [`super::tool_options::TOOL_OPTIONS`].
    pub fn from_verified(xcode_build: String, store: &ParsedRuleStore) -> Self {
        Self::from_verified_against(xcode_build, store, super::tool_options::TOOL_OPTIONS)
    }

    /// Look up one hash-certified option rule by build setting name.
    pub fn get(&self, name: &str) -> Option<&StoredOptionEntry> {
        self.options.get(name)
    }

    /// Declared Xcode `Type` (`Boolean`, `Enumeration`, `String`, `StringList`, `Path`, etc.) for
    /// a certified option name (used by Layer A evaluation and B-5 `--redact-report`).
    pub fn option_type(&self, name: &str) -> Option<&str> {
        self.get(name)?.option_type()
    }
}

/// Options, spec-block headers, and preserved semantic rule bodies parsed from
/// [`TOOL_SPEC_FILES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToolSpecs {
    pub options: Vec<ParsedToolOption>,
    pub blocks: Vec<ParsedSpecBlock>,
    pub rule_store: ParsedRuleStore,
}

/// Core compiler, linker, asset-catalog and Metal specifications.
pub const CORE_TOOL_SPEC_FILES: &[&str] = &[
    "Swift.xcspec",
    "Clang.xcspec",
    "Ld.xcspec",
    "Libtool.xcspec",
    "AssetCatalogCompiler.xcspec",
    "MetalCompiler.xcspec",
    "MetalLinker.xcspec",
];

/// Complete ordered list of specification files guarded by the Direct engine:
/// - 7 core tool specs (`Swift`, `Clang`, `Ld`, `Libtool`, `AssetCatalogCompiler`, `MetalCompiler`,
///   `MetalLinker`),
/// - 5 domain-extension specs (`watchOSShared`, `tvOSShared`, `xrOSShared`, `Embedded-Simulator`,
///   `DarwinLibtool`),
/// - 3 external default-provider specs (`CoreBuildSystem`, `NativeBuildSystem`, `CopyPNGFile`).
pub const TOOL_SPEC_FILES: &[&str] = &[
    "Swift.xcspec",
    "Clang.xcspec",
    "Ld.xcspec",
    "Libtool.xcspec",
    "AssetCatalogCompiler.xcspec",
    "MetalCompiler.xcspec",
    "MetalLinker.xcspec",
    "watchOSShared.xcspec",
    "tvOSShared.xcspec",
    "xrOSShared.xcspec",
    "Embedded-Simulator.xcspec",
    "DarwinLibtool.xcspec",
    "CoreBuildSystem.xcspec",
    "NativeBuildSystem.xcspec",
    "CopyPNGFile.xcspec",
];

/// Specification files introduced in newer Xcode releases (such as `DarwinLibtool.xcspec` in
/// Xcode 27) that do not exist anywhere in older Xcode installations (such as Xcode 26.x).
///
/// When a framework ships one of these files in any directory, every specification set under that
/// framework must still include it (so partial/broken newer-Xcode split sets continue to fail
/// closed). When absent across an entire older Xcode framework, an empty placeholder `()` stands
/// in so older Xcode builds compare cleanly against the table instead of failing as `Unreadable`.
pub const OPTIONAL_OLDER_XCODE_SPEC_FILES: &[&str] = &["DarwinLibtool.xcspec"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecFileKind {
    Tool(&'static str),
    ExternalDefaults,
}

fn spec_file_kind_from_filename(file_name: &str) -> SpecFileKind {
    match file_name {
        "Swift.xcspec" => SpecFileKind::Tool("Swift"),
        "Clang.xcspec" => SpecFileKind::Tool("Clang"),
        "Ld.xcspec" | "Embedded-Simulator.xcspec" => SpecFileKind::Tool("Ld"),
        "Libtool.xcspec" | "DarwinLibtool.xcspec" => SpecFileKind::Tool("Libtool"),
        "AssetCatalogCompiler.xcspec"
        | "watchOSShared.xcspec"
        | "tvOSShared.xcspec"
        | "xrOSShared.xcspec" => SpecFileKind::Tool("AssetCatalogCompiler"),
        "MetalCompiler.xcspec" => SpecFileKind::Tool("MetalCompiler"),
        "MetalLinker.xcspec" => SpecFileKind::Tool("MetalLinker"),
        "CoreBuildSystem.xcspec" | "NativeBuildSystem.xcspec" | "CopyPNGFile.xcspec" => {
            SpecFileKind::ExternalDefaults
        }
        other => unreachable!("unclassified specification file in TOOL_SPEC_FILES: {other}"),
    }
}

/// Classify a specification block by its Xcode `Identifier` first so domain-extension specs that
/// grow new compiler/linker blocks are routed to the right tool, falling back to the spec filename
/// only when `Identifier` is absent or synthetic (e.g. unit-test fixtures).
fn classify_spec_block(item_type: Option<&str>, block_id: &str, spec_file: &str) -> SpecFileKind {
    match block_id {
        "com.apple.xcode.tools.swift.compiler"
        | "com.apple.build-tools.swift-abi-checker"
        | "com.apple.build-tools.swift-abi-generation" => SpecFileKind::Tool("Swift"),
        id if id.starts_with("com.apple.compilers.llvm.clang.") => SpecFileKind::Tool("Clang"),
        "com.apple.pbx.linkers.ld" => SpecFileKind::Tool("Ld"),
        "com.apple.pbx.linkers.libtool" => SpecFileKind::Tool("Libtool"),
        "com.apple.compilers.assetcatalog" => SpecFileKind::Tool("AssetCatalogCompiler"),
        "com.apple.compilers.metal" => SpecFileKind::Tool("MetalCompiler"),
        "com.apple.compilers.metal-linker" => SpecFileKind::Tool("MetalLinker"),
        "com.apple.buildsettings.standard"
        | "com.apple.build-system.core"
        | "com.apple.build-system.native"
        | "com.apple.build-tasks.copy-png-file" => SpecFileKind::ExternalDefaults,
        _ if item_type == Some("BuildSystem") => SpecFileKind::ExternalDefaults,
        _ => spec_file_kind_from_filename(spec_file),
    }
}

const CMD_LINE_KEYS: &[&str] = &[
    "CommandLineArgs",
    "CommandLineFlag",
    "CommandLinePrefixFlag",
    "AdditionalLinkerArgs",
    "SetValueInEnvironmentVariable",
];

/// Purely cosmetic UI metadata keys excluded from [`ParsedToolOption::rule_hash`] so Xcode Build
/// Settings copy or layout edits do not trigger false specification drift.
///
/// `AppearsAfter` is intentionally NOT cosmetic: it governs command-line flag ordering and is
/// hash-certified in every option's rule closure.
const COSMETIC_OPTION_KEYS: &[&str] = &[
    "Basic",
    "Category",
    "Description",
    "DisplayName",
    "DisplayValues",
    "UIType",
];

const COSMETIC_AND_CONDITION_OPTION_KEYS: &[&str] = &[
    "Basic",
    "Category",
    "Condition",
    "Description",
    "DisplayName",
    "DisplayValues",
    "UIType",
];

/// Top-level spec block keys excluded from [`ParsedSpecBlock::header_hash`]: `Options` (hashed
/// separately in [`ParsedToolOption`]) and UI/progress/diagnostic-parser display metadata.
const COSMETIC_BLOCK_KEYS: &[&str] = &[
    "Category",
    "CommandOutputParser",
    "CommandResultsPostprocessor",
    "Description",
    "DisplayName",
    "ExecDescription",
    "ExecDescriptionForPrecompile",
    "LanguageVersionDisplayNames",
    "MessageCategoryInfoOptions",
    "Name",
    "Options",
    "ProgressDescription",
    "ProgressDescriptionForPrecompile",
    "RelatedDisplaySpecifications",
    "RuleName",
    "ShowInCompilerSelectionPopup",
    "ShowOnlySelfDefinedProperties",
    "Summary",
    "Vendor",
];

fn option_affects_command_line(d: &PbxDictRef<'_>) -> bool {
    if CMD_LINE_KEYS.iter().any(|k| d.contains_key(k)) {
        return true;
    }
    d.get("Values")
        .and_then(PbxValueRef::as_array)
        .is_some_and(|vals| {
            vals.iter().any(|v| {
                v.as_dict()
                    .is_some_and(|vd| CMD_LINE_KEYS.iter().any(|k| vd.contains_key(k)))
            })
        })
}

fn pbx_dict_to_spec_dict(
    d: &PbxDictRef<'_>,
    excluded_keys: &[&str],
    strip_values_cosmetic: bool,
) -> BTreeMap<String, SpecValue> {
    let mut out = BTreeMap::new();
    for (k, v) in d.iter_sorted() {
        if excluded_keys.contains(&k) {
            continue;
        }
        // Only the option dict itself and dict items inside `Values` carry UI metadata keys.
        // Inside `CommandLineArgs = { ... }` or other flag maps, keys are literal setting values
        // and must never be stripped.
        let child_strip = strip_values_cosmetic && k == "Values";
        out.insert(k.to_string(), pbx_value_to_spec_value(v, child_strip));
    }
    out
}

fn pbx_value_to_spec_value(v: &PbxValueRef<'_>, strip_cosmetic: bool) -> SpecValue {
    match v {
        PbxValueRef::String(s) => SpecValue::String(s.as_ref().to_string()),
        PbxValueRef::Data(b) => SpecValue::Data(b.clone()),
        PbxValueRef::Array(items) => SpecValue::Array(
            items
                .iter()
                .map(|item| pbx_value_to_spec_value(item, strip_cosmetic))
                .collect(),
        ),
        PbxValueRef::Dict(d) => {
            let excluded = if strip_cosmetic {
                COSMETIC_OPTION_KEYS
            } else {
                &[]
            };
            SpecValue::Dict(pbx_dict_to_spec_dict(d, excluded, strip_cosmetic))
        }
    }
}

fn hash_spec_dict(h: &mut Sha256, d: &BTreeMap<String, SpecValue>, strip_default_value: bool) {
    let count = d
        .keys()
        .filter(|k| !(strip_default_value && k.as_str() == "DefaultValue"))
        .count();
    h.update(b"D");
    h.update((count as u64).to_le_bytes());
    for (k, v) in d {
        if strip_default_value && k == "DefaultValue" {
            continue;
        }
        h.update((k.len() as u64).to_le_bytes());
        h.update(k.as_bytes());
        hash_spec_value(h, v);
    }
}

fn hash_spec_value(h: &mut Sha256, v: &SpecValue) {
    match v {
        SpecValue::String(s) => {
            h.update(b"S");
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        SpecValue::Data(b) => {
            h.update(b"B");
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        }
        SpecValue::Array(items) => {
            h.update(b"A");
            h.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_spec_value(h, item);
            }
        }
        SpecValue::Dict(d) => hash_spec_dict(h, d, false),
    }
}

/// Strip a depth-0 `:modifier` suffix from the inside of `$(...)` or `${...}` without breaking
/// modifiers inside nested macro expansions.
fn strip_top_level_modifier(inner: &str) -> &str {
    let b = inner.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'$' && (b[i + 1] == b'(' || b[i + 1] == b'{') {
            depth += 1;
            i += 2;
            continue;
        }
        if depth > 0 && (b[i] == b')' || b[i] == b'}') {
            depth -= 1;
        } else if depth == 0 && b[i] == b':' {
            return &inner[..i];
        }
        i += 1;
    }
    inner
}

/// Extract direct setting names (`$(NAME)` / `${NAME:mod}`) and dynamic derived-setting prefixes
/// (`$(PREFIX_$(VAR)...)`) from `s`.
fn extract_macro_refs(s: &str, exact: &mut BTreeSet<String>, prefixes: &mut BTreeSet<String>) {
    let b = s.as_bytes();
    let mut stack: Vec<(usize, u8)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'$' && (b[i + 1] == b'(' || b[i + 1] == b'{') {
            let close = if b[i + 1] == b'(' { b')' } else { b'}' };
            stack.push((i + 2, close));
            i += 2;
            continue;
        }
        if stack.last().is_some_and(|&(_, close)| b[i] == close) {
            let (start, _) = stack.pop().expect("checked");
            let base = strip_top_level_modifier(&s[start..i]);
            if !base.is_empty() && base.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                exact.insert(base.to_string());
            } else {
                let next_dollar = [base.find("$("), base.find("${")]
                    .into_iter()
                    .flatten()
                    .min();
                if let Some(pos) = next_dollar {
                    let prefix = &base[..pos];
                    if !prefix.is_empty()
                        && prefix
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        prefixes.insert(prefix.to_string());
                    }
                }
            }
        }
        i += 1;
    }
}

fn collect_spec_dict_macro_refs(
    d: &BTreeMap<String, SpecValue>,
    excluded_keys: &[&str],
    exact: &mut BTreeSet<String>,
    prefixes: &mut BTreeSet<String>,
) {
    for (k, v) in d {
        if excluded_keys.contains(&k.as_str()) {
            continue;
        }
        collect_spec_value_macro_refs(v, exact, prefixes);
    }
}

fn collect_spec_value_macro_refs(
    v: &SpecValue,
    exact: &mut BTreeSet<String>,
    prefixes: &mut BTreeSet<String>,
) {
    match v {
        SpecValue::String(s) => extract_macro_refs(s, exact, prefixes),
        SpecValue::Array(items) => {
            for item in items {
                collect_spec_value_macro_refs(item, exact, prefixes);
            }
        }
        SpecValue::Dict(d) => collect_spec_dict_macro_refs(d, &[], exact, prefixes),
        SpecValue::Data(_) => {}
    }
}

/// Transitive closure of non-command-line helper options and external default definitions
/// reachable from initial `exact` / `prefixes` macro references (plus `self_external_name`, when
/// an option's own name is overridden by a build-system default spec).
fn expand_stored_closures(
    self_external_name: Option<&str>,
    exact: &mut BTreeSet<String>,
    prefixes: &mut BTreeSet<String>,
    helper_defs: &BTreeMap<String, Vec<StoredOptionDef>>,
    external_defs: &BTreeMap<String, Vec<StoredOptionDef>>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut matched_helpers: BTreeSet<String> = BTreeSet::new();
    let mut matched_external: BTreeSet<String> = BTreeSet::new();
    loop {
        let mut added = false;
        for (h_name, defs) in helper_defs {
            if matched_helpers.contains(h_name.as_str()) {
                continue;
            }
            if exact.contains(h_name.as_str())
                || prefixes.iter().any(|p| h_name.starts_with(p.as_str()))
            {
                matched_helpers.insert(h_name.clone());
                added = true;
                for def in defs {
                    collect_spec_dict_macro_refs(&def.dict, &[], exact, prefixes);
                }
            }
        }
        for (e_name, defs) in external_defs {
            if matched_external.contains(e_name.as_str()) {
                continue;
            }
            if self_external_name == Some(e_name.as_str())
                || exact.contains(e_name.as_str())
                || prefixes.iter().any(|p| e_name.starts_with(p.as_str()))
            {
                matched_external.insert(e_name.clone());
                added = true;
                for def in defs {
                    collect_spec_dict_macro_refs(&def.dict, &[], exact, prefixes);
                }
            }
        }
        if !added {
            break;
        }
    }
    (matched_helpers, matched_external)
}

fn hash_option_closure_stored(
    h: &mut Sha256,
    matched: &BTreeSet<String>,
    defs_by_name: &BTreeMap<String, Vec<StoredOptionDef>>,
) {
    h.update((matched.len() as u64).to_le_bytes());
    for name in matched {
        h.update((name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        let defs = &defs_by_name[name];
        h.update((defs.len() as u64).to_le_bytes());
        for def in defs {
            for part in [&def.source, &def.block_id, &def.domain] {
                h.update((part.len() as u64).to_le_bytes());
                h.update(part.as_bytes());
            }
            hash_spec_dict(h, &def.dict, false);
        }
    }
}

/// Collect `Condition` strings across all command-line-affecting definitions of one option.
/// Returns an empty `Vec` if ANY definition has no valid non-empty string `Condition` (meaning
/// that definition is unconditionally active, so the option cannot be suppressed by a condition).
fn extract_option_conditions_stored(defs: &[StoredOptionDef]) -> Vec<String> {
    let mut conds: BTreeSet<String> = BTreeSet::new();
    for def in defs {
        let Some(cond) = def
            .dict
            .get("Condition")
            .and_then(SpecValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Vec::new();
        };
        conds.insert(cond.to_string());
    }
    conds.into_iter().collect()
}

/// Compute the canonical SHA-256 rule-closure hash for one option from its preserved semantic
/// definitions plus helper/external closures. Shared identically by live `.xcspec` parsing and
/// self-verifying disk-cache reloads.
pub(crate) fn compute_rule_closure_hash_stored(
    opt_name: &str,
    defs: &[StoredOptionDef],
    helper_defs: &BTreeMap<String, Vec<StoredOptionDef>>,
    external_defs: &BTreeMap<String, Vec<StoredOptionDef>>,
) -> (String, BTreeSet<String>, BTreeSet<String>) {
    let mut exact = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for def in defs {
        collect_spec_dict_macro_refs(&def.dict, &[], &mut exact, &mut prefixes);
    }
    let (matched_helpers, matched_external) = expand_stored_closures(
        Some(opt_name),
        &mut exact,
        &mut prefixes,
        helper_defs,
        external_defs,
    );

    let mut h = Sha256::new();
    h.update(b"xcspec-rule-closure-v4\0");
    h.update((defs.len() as u64).to_le_bytes());
    // The primary definition's `tool` and `DefaultValue` are tracked directly in
    // `ParsedToolOption::{tool, default}`, keeping `rule_hash` orthogonal to simple literal
    // default-only or tool-move changes. Absolute `spec_order` is intentionally excluded from
    // `rule_hash` so inserting an unrelated UI option in a future Xcode release does not drift
    // every downstream option; relative order across certified Layer A batches is verified
    // explicitly during disk-cache reload and Layer A evaluation instead. The enclosing
    // spec-block `Identifier` and `_Domain` are always hashed, `AppearsAfter` is hashed inside
    // `dict`, and secondary definitions of a shared option name fold in their `tool`, `block_id`,
    // `domain`, and `DefaultValue` so changes in a second spec or domain extension cannot hide
    // behind the primary definition.
    if let Some(first) = defs.first() {
        h.update((first.block_id.len() as u64).to_le_bytes());
        h.update(first.block_id.as_bytes());
        h.update((first.domain.len() as u64).to_le_bytes());
        h.update(first.domain.as_bytes());
        hash_spec_dict(&mut h, &first.dict, true);
    }
    for def in defs.iter().skip(1) {
        for part in [&def.source, &def.block_id, &def.domain] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        hash_spec_dict(&mut h, &def.dict, false);
    }
    hash_option_closure_stored(&mut h, &matched_helpers, helper_defs);
    hash_option_closure_stored(&mut h, &matched_external, external_defs);
    let hash = hex::encode(h.finalize())[..RULE_HASH_HEX_LEN].to_string();
    (hash, matched_helpers, matched_external)
}

fn compute_block_header_hash_stored(
    tool: &str,
    dict: &BTreeMap<String, SpecValue>,
    helper_defs: &BTreeMap<String, Vec<StoredOptionDef>>,
    external_defs: &BTreeMap<String, Vec<StoredOptionDef>>,
) -> (String, BTreeSet<String>, BTreeSet<String>) {
    let mut exact = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    collect_spec_dict_macro_refs(dict, &[], &mut exact, &mut prefixes);
    let (matched_helpers, matched_external) =
        expand_stored_closures(None, &mut exact, &mut prefixes, helper_defs, external_defs);

    let mut h = Sha256::new();
    h.update(b"xcspec-block-header-v2\0");
    h.update((tool.len() as u64).to_le_bytes());
    h.update(tool.as_bytes());
    hash_spec_dict(&mut h, dict, false);
    hash_option_closure_stored(&mut h, &matched_helpers, helper_defs);
    hash_option_closure_stored(&mut h, &matched_external, external_defs);
    let hash = hex::encode(h.finalize())[..RULE_HASH_HEX_LEN].to_string();
    (hash, matched_helpers, matched_external)
}

/// Command-line options and spec-block headers from [`TOOL_SPEC_FILES`] under `root` (searched
/// recursively, the first path in sorted order wins). Strict: every file in [`TOOL_SPEC_FILES`]
/// must exist (used for snapshot regeneration and strict table verification).
pub fn read_tool_specs(root: &Path) -> Result<ParsedToolSpecs> {
    read_tool_specs_with_optional(root, false)
}

/// Like [`read_tool_specs`], optionally allowing [`OPTIONAL_OLDER_XCODE_SPEC_FILES`] to be absent
/// when reading pre-Xcode-27 installations for cross-version comparison.
pub(crate) fn read_tool_specs_with_optional(
    root: &Path,
    allow_optional_older: bool,
) -> Result<ParsedToolSpecs> {
    let mut files = Vec::new();
    collect_xcspec_files(root, &mut files)?;
    files.sort();
    let mut texts: Vec<(PathBuf, String)> = Vec::new();
    for want in TOOL_SPEC_FILES {
        let Some(f) = files
            .iter()
            .find(|f| f.file_name().and_then(|n| n.to_str()) == Some(*want))
        else {
            if allow_optional_older && OPTIONAL_OLDER_XCODE_SPEC_FILES.contains(want) {
                texts.push((root.join(want), "()".to_string()));
                continue;
            }
            anyhow::bail!("{want} not found under {}", root.display());
        };
        let text = fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        texts.push((f.clone(), text));
    }
    parse_tool_specs(texts.iter().map(|(p, t)| (p.as_path(), t.as_str())))
}

/// Command-line options and spec-block headers of the texts of [`TOOL_SPEC_FILES`], given in that
/// order as `(path, text)` (the path names the file in errors).
pub(crate) fn parse_tool_specs<'a>(
    specs: impl IntoIterator<Item = (&'a Path, &'a str)>,
) -> Result<ParsedToolSpecs> {
    let mut parsed_specs: Vec<(&'static str, PbxValueRef<'a>)> = Vec::new();
    for (want, (f, text)) in TOOL_SPEC_FILES.iter().zip(specs) {
        let parsed = OpenStepParser::new(text)
            .parse_root_ref()
            .with_context(|| format!("parsing {}", f.display()))?;
        parsed_specs.push((*want, parsed));
    }
    anyhow::ensure!(
        parsed_specs.len() == TOOL_SPEC_FILES.len(),
        "{} of the {} tool specifications given",
        parsed_specs.len(),
        TOOL_SPEC_FILES.len()
    );
    let mut cmd_grouped: BTreeMap<String, Vec<StoredOptionDef>> = BTreeMap::new();
    let mut helper_grouped: BTreeMap<String, Vec<StoredOptionDef>> = BTreeMap::new();
    let mut external_grouped: BTreeMap<String, Vec<StoredOptionDef>> = BTreeMap::new();
    let mut tool_spec_order: BTreeMap<&'static str, u32> = BTreeMap::new();
    let mut external_spec_order: BTreeMap<&'static str, u32> = BTreeMap::new();
    let mut block_dicts: Vec<(&'static str, &str, &str, BTreeMap<String, SpecValue>)> = Vec::new();
    let mut seen_blocks: BTreeSet<(&'static str, &str, &str)> = BTreeSet::new();
    for (spec_file, parsed) in &parsed_specs {
        let items: Vec<&PbxValueRef<'_>> = match parsed {
            PbxValueRef::Array(a) => a.iter().collect(),
            other => vec![other],
        };
        for item in items {
            let Some(item_dict) = item.as_dict() else {
                continue;
            };
            let item_type = item.get_str("Type");
            let block_id = item.get_str("Identifier").unwrap_or("");
            let domain = item.get_str("_Domain").unwrap_or("");
            let kind = classify_spec_block(item_type, block_id, spec_file);
            match kind {
                SpecFileKind::Tool(tool) => {
                    if matches!(item_type, None | Some("Compiler" | "Linker" | "Tool")) {
                        if !block_id.is_empty() {
                            anyhow::ensure!(
                                seen_blocks.insert((tool, block_id, domain)),
                                "duplicate specification block ({tool}, {block_id}, domain={domain:?})"
                            );
                            block_dicts.push((
                                tool,
                                block_id,
                                domain,
                                pbx_dict_to_spec_dict(item_dict, COSMETIC_BLOCK_KEYS, false),
                            ));
                        }
                        let next_order = tool_spec_order.entry(tool).or_insert(0);
                        for opt in item.get_array("Options").unwrap_or(&[]) {
                            let Some(d) = opt.as_dict() else { continue };
                            let Some(name) = opt.get_str("Name") else {
                                continue;
                            };
                            let spec_order = *next_order;
                            *next_order = next_order.saturating_add(1);
                            let stored = StoredOptionDef {
                                source: tool.to_string(),
                                block_id: block_id.to_string(),
                                domain: domain.to_string(),
                                spec_order,
                                dict: pbx_dict_to_spec_dict(d, COSMETIC_OPTION_KEYS, true),
                            };
                            if option_affects_command_line(d) {
                                cmd_grouped
                                    .entry(name.to_string())
                                    .or_default()
                                    .push(stored);
                            } else {
                                helper_grouped
                                    .entry(name.to_string())
                                    .or_default()
                                    .push(stored);
                            }
                        }
                    }
                }
                SpecFileKind::ExternalDefaults => {
                    if matches!(
                        item_type,
                        None | Some("BuildSystem" | "Compiler" | "Linker" | "Tool")
                    ) {
                        let next_order = external_spec_order.entry(*spec_file).or_insert(0);
                        for key in ["Options", "Properties"] {
                            for opt in item.get_array(key).unwrap_or(&[]) {
                                let Some(d) = opt.as_dict() else { continue };
                                let Some(name) = opt.get_str("Name") else {
                                    continue;
                                };
                                let spec_order = *next_order;
                                *next_order = next_order.saturating_add(1);
                                let stored = StoredOptionDef {
                                    source: (*spec_file).to_string(),
                                    block_id: block_id.to_string(),
                                    domain: domain.to_string(),
                                    spec_order,
                                    dict: pbx_dict_to_spec_dict(d, COSMETIC_OPTION_KEYS, true),
                                };
                                external_grouped
                                    .entry(name.to_string())
                                    .or_default()
                                    .push(stored);
                            }
                        }
                    }
                }
            }
        }
    }
    // Collect option names referenced via `$(NAME)` outside `Condition` by any OTHER option or
    // spec block header across the tracked tool specs. Even if an option's own definitions are all
    // conditional, another option (e.g. `CLANG_COVERAGE_MAPPING_LINKER_ARGS` referencing
    // `$(CLANG_COVERAGE_MAPPING)`) can still emit flags from it, so it must stay unconditional.
    let mut cross_referenced: BTreeSet<String> = BTreeSet::new();
    let mut unused_prefixes: BTreeSet<String> = BTreeSet::new();
    for (opt_name, defs) in cmd_grouped.iter().chain(helper_grouped.iter()) {
        let mut local_refs = BTreeSet::new();
        for def in defs {
            collect_spec_dict_macro_refs(
                &def.dict,
                COSMETIC_AND_CONDITION_OPTION_KEYS,
                &mut local_refs,
                &mut unused_prefixes,
            );
        }
        for r in local_refs {
            if r != *opt_name {
                cross_referenced.insert(r);
            }
        }
    }
    for (_, _, _, block_dict) in &block_dicts {
        collect_spec_dict_macro_refs(block_dict, &[], &mut cross_referenced, &mut unused_prefixes);
    }

    let mut options = Vec::with_capacity(cmd_grouped.len());
    let mut stored_options: BTreeMap<String, StoredOptionEntry> = BTreeMap::new();
    let mut used_helpers: BTreeSet<String> = BTreeSet::new();
    let mut used_externals: BTreeSet<String> = BTreeSet::new();
    for (name, defs) in cmd_grouped {
        let first = &defs[0];
        let conditions = if cross_referenced.contains(name.as_str()) {
            Vec::new()
        } else {
            extract_option_conditions_stored(&defs)
        };
        let default = first
            .dict
            .get("DefaultValue")
            .map(flatten_spec_value)
            .unwrap_or_default();
        let tool = first.source.clone();
        let (rule_hash, mh, me) =
            compute_rule_closure_hash_stored(&name, &defs, &helper_grouped, &external_grouped);
        used_helpers.extend(mh);
        used_externals.extend(me);
        options.push(ParsedToolOption {
            name: name.clone(),
            default: default.clone(),
            tool: tool.clone(),
            rule_hash: rule_hash.clone(),
            conditions: conditions.clone(),
        });
        stored_options.insert(
            name,
            StoredOptionEntry {
                default,
                tool,
                rule_hash,
                conditions,
                defs,
            },
        );
    }
    let mut blocks: Vec<ParsedSpecBlock> = Vec::with_capacity(block_dicts.len());
    let mut stored_blocks: Vec<StoredSpecBlock> = Vec::with_capacity(block_dicts.len());
    for (tool, id, domain, dict) in block_dicts {
        let (header_hash, mh, me) =
            compute_block_header_hash_stored(tool, &dict, &helper_grouped, &external_grouped);
        used_helpers.extend(mh);
        used_externals.extend(me);
        blocks.push(ParsedSpecBlock {
            tool: tool.to_string(),
            identifier: id.to_string(),
            domain: domain.to_string(),
            header_hash: header_hash.clone(),
        });
        stored_blocks.push(StoredSpecBlock {
            tool: tool.to_string(),
            identifier: id.to_string(),
            domain: domain.to_string(),
            header_hash,
            dict,
        });
    }
    blocks.sort_by(|a, b| {
        (&a.tool, &a.identifier, &a.domain).cmp(&(&b.tool, &b.identifier, &b.domain))
    });
    stored_blocks.sort_by(|a, b| {
        (&a.tool, &a.identifier, &a.domain).cmp(&(&b.tool, &b.identifier, &b.domain))
    });
    let rule_store = ParsedRuleStore {
        options: stored_options,
        blocks: stored_blocks,
        helpers: helper_grouped
            .into_iter()
            .filter(|(k, _)| used_helpers.contains(k.as_str()))
            .collect(),
        externals: external_grouped
            .into_iter()
            .filter(|(k, _)| used_externals.contains(k.as_str()))
            .collect(),
    };
    Ok(ParsedToolSpecs {
        options,
        blocks,
        rule_store,
    })
}

/// Rust source of `tool_options.rs` for `specs` read from Xcode build `xcode_build`.
pub fn render_tool_options(specs: &ParsedToolSpecs, xcode_build: &str) -> String {
    let mut s = String::new();
    s.push_str("//! Generated from Xcode's compiler, linker, asset-catalog and Metal specifications (Apache-2.0, SwiftBuild/XCBuild).\n");
    s.push_str("//! Do not edit: regenerate with\n");
    s.push_str(
        "//! `XCLOOM_REGEN_PRODUCT_SPEC=1 cargo test -p xcloom-direct --lib product_spec`.\n\n",
    );
    s.push_str(&format!(
        "/// Xcode build the options were read from.\npub const TOOL_OPTIONS_XCODE_BUILD: &str = {xcode_build:?};\n\n"
    ));
    s.push_str(
        "/// `(name, DefaultValue, tool, rule_hash, conditions)` of every option that changes a command line or tool environment.\n",
    );
    s.push_str("pub const TOOL_OPTIONS: &[(&str, &str, &str, &str, &[&str])] = &[\n");
    for o in &specs.options {
        s.push_str(&format!(
            "    ({:?}, {:?}, {:?}, {:?}, &[",
            o.name, o.default, o.tool, o.rule_hash
        ));
        for (idx, cond) in o.conditions.iter().enumerate() {
            if idx > 0 {
                s.push_str(", ");
            }
            s.push_str(&format!("{cond:?}"));
        }
        s.push_str("]),\n");
    }
    s.push_str("];\n\n");
    s.push_str(
        "/// `(tool, identifier, domain, header_hash)` of every compiler, linker and tool specification block.\n",
    );
    s.push_str("pub const TOOL_SPEC_BLOCKS: &[(&str, &str, &str, &str)] = &[\n");
    for b in &specs.blocks {
        s.push_str(&format!(
            "    ({:?}, {:?}, {:?}, {:?}),\n",
            b.tool, b.identifier, b.domain, b.header_hash
        ));
    }
    s.push_str("];\n");
    s
}

#[cfg(test)]
pub(crate) mod test_snapshot {
    use super::*;

    /// Extract a minimal self-verifying [`ParsedRuleStore`] slice covering `seed_options` plus
    /// every transitively referenced option, `AppearsAfter` predecessor, helper option, and
    /// external default required to certify and evaluate those options identically to the full
    /// Xcode specification set.
    pub(crate) fn extract_rule_store_slice(
        store: &ParsedRuleStore,
        seed_options: &[&str],
    ) -> ParsedRuleStore {
        let mut selected_options: BTreeSet<String> =
            seed_options.iter().map(|s| (*s).to_string()).collect();
        let mut selected_helpers: BTreeSet<String> = BTreeSet::new();
        let mut selected_externals: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut added = false;
            let current_opts: Vec<String> = selected_options.iter().cloned().collect();
            for name in current_opts {
                let Some(entry) = store.options.get(&name) else {
                    continue;
                };
                let mut cursor = entry.appears_after();
                let mut visited = BTreeSet::new();
                visited.insert(name.as_str());
                while let Some(after) = cursor {
                    if !visited.insert(after) {
                        break;
                    }
                    if store.options.contains_key(after)
                        && selected_options.insert(after.to_string())
                    {
                        added = true;
                    }
                    cursor = store.options.get(after).and_then(|e| e.appears_after());
                }

                let mut exact = BTreeSet::new();
                let mut prefixes = BTreeSet::new();
                for def in &entry.defs {
                    collect_spec_dict_macro_refs(&def.dict, &[], &mut exact, &mut prefixes);
                }
                let (mh, me) = expand_stored_closures(
                    Some(name.as_str()),
                    &mut exact,
                    &mut prefixes,
                    &store.helpers,
                    &store.externals,
                );
                for h in mh {
                    if selected_helpers.insert(h) {
                        added = true;
                    }
                }
                for e in me {
                    if selected_externals.insert(e) {
                        added = true;
                    }
                }
                for var in &exact {
                    if store.options.contains_key(var) && selected_options.insert(var.clone()) {
                        added = true;
                    }
                }
            }
            if !added {
                break;
            }
        }

        ParsedRuleStore {
            options: store
                .options
                .iter()
                .filter(|(k, _)| selected_options.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            blocks: Vec::new(),
            helpers: store
                .helpers
                .iter()
                .filter(|(k, _)| selected_helpers.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            externals: store
                .externals
                .iter()
                .filter(|(k, _)| selected_externals.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// Render a [`ParsedRuleStore`] as deterministic, line-per-entry JSON so diffs stay localized
    /// to individual options/helpers/externals without multi-thousand-line pretty-print whitespace.
    pub(crate) fn render_rule_store_snapshot_json(store: &ParsedRuleStore) -> String {
        fn write_map<V: Serialize>(
            out: &mut String,
            label: &str,
            map: &BTreeMap<String, V>,
            last: bool,
        ) {
            out.push_str(&format!("  \"{label}\": {{\n"));
            let len = map.len();
            for (idx, (k, v)) in map.iter().enumerate() {
                let key_json = serde_json::to_string(k).expect("serialize key");
                let val_json = serde_json::to_string(v).expect("serialize value");
                out.push_str("    ");
                out.push_str(&key_json);
                out.push_str(": ");
                out.push_str(&val_json);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(if last { "  }\n" } else { "  },\n" });
        }

        let mut out = String::from("{\n");
        write_map(&mut out, "options", &store.options, false);
        write_map(&mut out, "helpers", &store.helpers, false);
        write_map(&mut out, "externals", &store.externals, true);
        out.push_str("}\n");
        out
    }
}
