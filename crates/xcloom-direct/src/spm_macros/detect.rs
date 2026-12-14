//! Detection of SwiftPM `.macro(...)` targets from `dump-package` JSON or `Package.swift`.

use super::host_build::strip_darwin_cross_env;
use super::manifest::{
    dir_has_any_spm_manifest, extract_balanced_calls, extract_dep_names_from_call,
    extract_named_string_arg, list_confined_spm_manifests_in_dir,
};
use super::resolved::c99_identifier;
use super::SpmMacroTargetSpec;
use anyhow::Result;
use std::path::Path;
use std::process::Command;
use xcloom_core::swift_syntax::strip_swift_comments;

/// Extract `.macro(...)` (`type == "macro"`) targets from `swift package dump-package` JSON.
pub fn detect_spm_macro_targets_from_dump_json(
    val: &serde_json::Value,
    pkg_dir: &Path,
) -> Vec<SpmMacroTargetSpec> {
    let package_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Package")
        })
        .to_string();

    let mut out = Vec::new();
    let Some(tarr) = val.get("targets").and_then(|v| v.as_array()) else {
        return out;
    };

    for t in tarr {
        if t.get("type").and_then(|v| v.as_str()) != Some("macro") {
            continue;
        }
        let Some(name) = t
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let custom_path = t.get("path").and_then(|v| v.as_str()).map(str::to_string);
        let mut deps = Vec::new();
        if let Some(darr) = t.get("dependencies").and_then(|v| v.as_array()) {
            for d in darr {
                for key in ["byName", "target", "product"] {
                    if let Some(dn) = d
                        .get(key)
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        && !deps.iter().any(|x| x == dn)
                    {
                        deps.push(dn.to_string());
                    }
                }
            }
        }
        out.push(SpmMacroTargetSpec {
            package_name: package_name.clone(),
            package_dir: pkg_dir.to_path_buf(),
            target_name: name.to_string(),
            module_name: c99_identifier(name),
            custom_path,
            dependencies: deps,
            pin_closure: None,
        });
    }
    out
}

/// Pure-Rust offline fallback parser extracting `.macro(...)` targets from `Package.swift`.
pub fn detect_spm_macro_targets_from_manifest_str(
    manifest: &str,
    pkg_dir: &Path,
) -> Vec<SpmMacroTargetSpec> {
    let clean = strip_swift_comments(manifest);
    let package_name = clean
        .find("Package(")
        .and_then(|idx| extract_named_string_arg(&clean[idx + 8..], "name"))
        .unwrap_or_else(|| {
            pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Package")
                .to_string()
        });

    let mut out = Vec::new();
    for call_body in extract_balanced_calls(&clean, ".macro(") {
        let Some(name) = extract_named_string_arg(call_body, "name") else {
            continue;
        };
        let custom_path = extract_named_string_arg(call_body, "path");
        let deps = extract_dep_names_from_call(call_body);
        out.push(SpmMacroTargetSpec {
            package_name: package_name.clone(),
            package_dir: pkg_dir.to_path_buf(),
            target_name: name.clone(),
            module_name: c99_identifier(&name),
            custom_path,
            dependencies: deps,
            pin_closure: None,
        });
    }
    out
}

/// Detect `.macro(...)` targets in `pkg_dir/Package.swift` or `Package@swift-*.swift`
/// (`swift package dump-package` JSON when `swift_bin` succeeds, with pure-Rust offline parser fallback).
pub fn detect_spm_macro_targets(
    pkg_dir: &Path,
    swift_bin: Option<&Path>,
) -> Result<Vec<SpmMacroTargetSpec>> {
    if !dir_has_any_spm_manifest(pkg_dir) {
        return Ok(Vec::new());
    }

    if let Some(sb) = swift_bin {
        let mut cmd = Command::new(sb);
        cmd.args([
            "package",
            "--package-path",
            &pkg_dir.display().to_string(),
            "dump-package",
        ]);
        strip_darwin_cross_env(&mut cmd);
        if let Ok(out) = cmd.output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        {
            return Ok(detect_spm_macro_targets_from_dump_json(&val, pkg_dir));
        }
    }

    let manifests = list_confined_spm_manifests_in_dir(pkg_dir, pkg_dir)?;
    let mut merged: Vec<SpmMacroTargetSpec> = Vec::new();
    for (_, raw) in &manifests {
        for spec in detect_spm_macro_targets_from_manifest_str(raw, pkg_dir) {
            if !merged.iter().any(|m| m.target_name == spec.target_name) {
                merged.push(spec);
            }
        }
    }
    Ok(merged)
}
