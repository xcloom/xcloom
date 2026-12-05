//! Extended `.pbxproj` build rule, external `PBXLegacyTarget`, resource-type predicates,
//! and nested sub-`.xcodeproj` (`wrapper.pb-project`) discovery helpers.

use super::{
    ensure_path_confined_to_source_root, with_parsed_pbxproj_file_ref, PbxDictRef, PbxValueRef,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Synthetic product type assigned to parsed `PBXLegacyTarget` entries.
pub const PRODUCT_TYPE_LEGACY: &str = "com.apple.product-type.legacy";

/// Parsed `PBXBuildRule` attached to a `PBXNativeTarget`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxBuildRule {
    pub name: String,
    pub file_type: String,
    pub file_patterns: String,
    pub compiler_spec: String,
    pub script: String,
    #[serde(default)]
    pub input_files: Vec<String>,
    #[serde(default)]
    pub output_files: Vec<String>,
    #[serde(default)]
    pub output_files_compiler_flags: Vec<String>,
    #[serde(default)]
    pub run_once_per_architecture: bool,
}

/// Parsed external build-system metadata for a `PBXLegacyTarget`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbxLegacyTargetSpec {
    pub build_tool_path: String,
    pub build_arguments_string: String,
    pub build_working_directory: String,
    pub pass_build_settings_in_environment: bool,
}

pub fn is_intent_definition_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("intentdefinition"))
}

pub fn is_ml_model_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("mlmodel") || e.eq_ignore_ascii_case("mlpackage"))
}

pub fn is_scnassets_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("scnassets"))
}

pub fn is_spriteatlas_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("spriteatlas"))
}

pub fn is_assembly_source_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("s"))
}

/// Parse all `PBXBuildRule` objects attached to `target_obj.buildRules`.
pub(super) fn parse_pbx_build_rules(
    target_obj: &PbxValueRef<'_>,
    objects: &PbxDictRef<'_>,
) -> Vec<PbxBuildRule> {
    let mut rules = Vec::new();
    let Some(rule_ids) = target_obj.get_array("buildRules") else {
        return rules;
    };
    for rv in rule_ids {
        let Some(rid) = rv.as_str() else { continue };
        let Some(robj) = objects.get(rid) else {
            continue;
        };
        if robj.get_str("isa") != Some("PBXBuildRule") {
            continue;
        }
        let str_list = |key: &str| -> Vec<String> {
            robj.get_array(key)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let name = robj
            .get_str("name")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Custom Build Rule")
            .to_string();
        rules.push(PbxBuildRule {
            name,
            file_type: robj.get_str("fileType").unwrap_or("").to_string(),
            file_patterns: robj.get_str("filePatterns").unwrap_or("").to_string(),
            compiler_spec: robj.get_str("compilerSpec").unwrap_or("").to_string(),
            script: robj.get_str("script").unwrap_or("").to_string(),
            input_files: str_list("inputFiles"),
            output_files: str_list("outputFiles"),
            output_files_compiler_flags: str_list("outputFilesCompilerFlags"),
            run_once_per_architecture: robj.get_str("runOncePerArchitecture") == Some("1"),
        });
    }
    rules
}

/// Parse external build-system metadata from a `PBXLegacyTarget` object.
pub(super) fn parse_pbx_legacy_target(target_obj: &PbxValueRef<'_>) -> PbxLegacyTargetSpec {
    PbxLegacyTargetSpec {
        build_tool_path: target_obj
            .get_str("buildToolPath")
            .unwrap_or("/usr/bin/make")
            .to_string(),
        build_arguments_string: target_obj
            .get_str("buildArgumentsString")
            .unwrap_or("$(ACTION)")
            .to_string(),
        build_working_directory: target_obj
            .get_str("buildWorkingDirectory")
            .unwrap_or("")
            .to_string(),
        pass_build_settings_in_environment: target_obj.get_str("passBuildSettingsInEnvironment")
            != Some("0"),
    }
}

/// Match a single Xcode `PBXBuildRule` wildcard pattern (supporting `*`, `?`, and semicolon- or
/// whitespace-separated pattern lists like `"*.proto;*.pb"`).
pub fn pbx_build_rule_matches_path(rule: &PbxBuildRule, path: &Path) -> bool {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let full = path.to_string_lossy();
    let patterns = rule.file_patterns.trim();
    if !patterns.is_empty() {
        for pat in patterns
            .split(|c: char| c == ';' || c.is_ascii_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if wildcard_glob_match(pat, fname) || wildcard_glob_match(pat, &full) {
                return true;
            }
        }
        return false;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match rule.file_type.trim() {
        "sourcecode.c.c" => ext == "c",
        "sourcecode.c.objc" => ext == "m",
        "sourcecode.cpp.cpp" => matches!(ext.as_str(), "cpp" | "cc" | "cxx"),
        "sourcecode.cpp.objcpp" => ext == "mm",
        "sourcecode.swift" => ext == "swift",
        "sourcecode.asm" | "sourcecode.asm.asm" => ext == "s",
        "sourcecode.lex" => ext == "l" || ext == "lm",
        "sourcecode.yacc" => ext == "y" || ext == "ym",
        "sourcecode.mig" => ext == "defs",
        "file.intentdefinition" => ext == "intentdefinition",
        "file.mlmodel" => ext == "mlmodel" || ext == "mlpackage",
        _ => false,
    }
}

fn wildcard_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Discover nested sub-`.xcodeproj` paths (`wrapper.pb-project` file references and
/// `projectReferences[].ProjectRef`) declared inside `pbxproj_path`, confined strictly to
/// `confine_root`.
pub fn discover_subproject_paths_in_pbxproj(
    pbxproj_path: &Path,
    member_source_root: &Path,
    confine_root: &Path,
) -> Result<Vec<PathBuf>> {
    with_parsed_pbxproj_file_ref(pbxproj_path, None, |root| {
        let Some(root_dict) = root.as_dict() else {
            return Ok(Vec::new());
        };
        let Some(objects) = root_dict.get("objects").and_then(|v| v.as_dict()) else {
            return Ok(Vec::new());
        };
        let root_object_id = root_dict
            .get("rootObject")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(project_obj) = objects.get(root_object_id) else {
            return Ok(Vec::new());
        };

        let mut file_paths = BTreeMap::new();
        let mut variant_groups = BTreeMap::new();
        let mut sync_dirs = BTreeMap::new();
        if let Some(main_group_id) = project_obj.get_str("mainGroup") {
            let mut visited = BTreeSet::new();
            super::plan::walk_pbx_group(
                objects,
                main_group_id,
                member_source_root,
                member_source_root,
                &mut visited,
                &mut file_paths,
                &mut variant_groups,
                &mut sync_dirs,
            );
        }
        for (id, obj) in objects {
            if !file_paths.contains_key(id)
                && obj.get_str("isa") == Some("PBXFileReference")
                && let Some(p) = obj.get_str("path")
            {
                file_paths.insert(
                    id.to_string(),
                    super::plan::resolve_pbx_node_path(
                        member_source_root,
                        member_source_root,
                        obj,
                        p,
                    ),
                );
            }
        }

        let mut sub_ids: BTreeSet<String> = BTreeSet::new();
        if let Some(proj_refs) = project_obj.get_array("projectReferences") {
            for entry in proj_refs {
                if let Some(pref_id) = entry.get_str("ProjectRef") {
                    sub_ids.insert(pref_id.to_string());
                }
            }
        }
        for (id, obj) in objects {
            if obj.get_str("isa") == Some("PBXFileReference") {
                let ftype = obj
                    .get_str("lastKnownFileType")
                    .or_else(|| obj.get_str("explicitFileType"))
                    .unwrap_or("");
                let path_is_proj = obj
                    .get_str("path")
                    .is_some_and(|p| p.ends_with(".xcodeproj"));
                if ftype == "wrapper.pb-project" || path_is_proj {
                    sub_ids.insert(id.to_string());
                }
            }
        }

        let self_xp = pbxproj_path.parent().unwrap_or(pbxproj_path);
        let self_canon = fs::canonicalize(self_xp).unwrap_or_else(|_| self_xp.to_path_buf());
        let mut out: Vec<PathBuf> = Vec::new();
        let mut seen_canon: BTreeSet<PathBuf> = BTreeSet::new();
        seen_canon.insert(self_canon);

        for sid in sub_ids {
            let Some(p) = file_paths.get(&sid) else {
                continue;
            };
            if !p.join("project.pbxproj").is_file() {
                continue;
            }
            if ensure_path_confined_to_source_root(p, confine_root, "subproject .xcodeproj")
                .is_err()
            {
                continue;
            }
            let canon = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            if seen_canon.insert(canon) {
                out.push(p.clone());
            }
        }
        out.sort();
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_rule_glob_matching_handles_patterns_and_file_types() {
        let rule = PbxBuildRule {
            name: "Proto".into(),
            file_type: "pattern.proxy".into(),
            file_patterns: "*.proto;*.pb".into(),
            compiler_spec: "com.apple.compilers.proxy.script".into(),
            script: "echo ok".into(),
            input_files: Vec::new(),
            output_files: Vec::new(),
            output_files_compiler_flags: Vec::new(),
            run_once_per_architecture: false,
        };
        assert!(pbx_build_rule_matches_path(
            &rule,
            Path::new("Sources/Msg.proto")
        ));
        assert!(pbx_build_rule_matches_path(
            &rule,
            Path::new("Schema/Foo.pb")
        ));
        assert!(!pbx_build_rule_matches_path(
            &rule,
            Path::new("Sources/App.swift")
        ));
    }
}
