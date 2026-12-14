//! Parser for `swift-frontend -scan-dependencies` JSON `ModuleDependencyGraph` payloads.

use super::{
    ExplicitBridgingHeader, ExplicitModuleDetails, ExplicitModuleGraph, ExplicitModuleId,
    ExplicitModuleNode,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn parse_module_id_json(val: &JsonValue) -> Result<ExplicitModuleId> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("module id is not a JSON object"))?;
    if let Some(name) = obj.get("swift").and_then(JsonValue::as_str) {
        return Ok(ExplicitModuleId::Swift(name.to_string()));
    }
    if let Some(name) = obj.get("swiftPrebuiltExternal").and_then(JsonValue::as_str) {
        return Ok(ExplicitModuleId::SwiftPrebuiltExternal(name.to_string()));
    }
    if let Some(name) = obj.get("clang").and_then(JsonValue::as_str) {
        return Ok(ExplicitModuleId::Clang(name.to_string()));
    }
    bail!("unsupported module id kind in -scan-dependencies JSON: {val}")
}

fn json_string_array(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_bridging_header_json(val: &JsonValue) -> Option<ExplicitBridgingHeader> {
    let obj = val.as_object()?;
    let path = obj.get("path")?.as_str()?.to_string();
    let source_files = json_string_array(obj.get("sourceFiles"));
    let module_dependencies = json_string_array(obj.get("moduleDependencies"));
    let command_line = json_string_array(obj.get("commandLine"));
    Some(ExplicitBridgingHeader {
        path,
        source_files,
        module_dependencies,
        command_line,
    })
}

/// Parse Apple's `swift-frontend -scan-dependencies` JSON output into a cycle-checked,
/// topologically sorted [`ExplicitModuleGraph`].
pub fn parse_scan_dependencies_json(raw_json: &str) -> Result<ExplicitModuleGraph> {
    let root: JsonValue =
        serde_json::from_str(raw_json).context("parsing swift-frontend -scan-dependencies JSON")?;
    let main_module_name = root
        .get("mainModuleName")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing mainModuleName in -scan-dependencies JSON"))?
        .to_string();
    let modules_arr = root
        .get("modules")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| anyhow!("missing modules array in -scan-dependencies JSON"))?;
    if !modules_arr.len().is_multiple_of(2) {
        bail!(
            "malformed modules array in -scan-dependencies JSON (odd length {})",
            modules_arr.len()
        );
    }

    let mut nodes: BTreeMap<ExplicitModuleId, ExplicitModuleNode> = BTreeMap::new();
    let mut i = 0usize;
    while i < modules_arr.len() {
        let id = parse_module_id_json(&modules_arr[i])?;
        let info = modules_arr[i + 1]
            .as_object()
            .ok_or_else(|| anyhow!("module entry for {:?} is not a JSON object", id))?;
        let module_path = info
            .get("modulePath")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        let source_files = json_string_array(info.get("sourceFiles"));
        let mut direct_dependencies = Vec::new();
        if let Some(deps_arr) = info.get("directDependencies").and_then(JsonValue::as_array) {
            for dv in deps_arr {
                direct_dependencies.push(parse_module_id_json(dv)?);
            }
        }
        let details_obj = info
            .get("details")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| anyhow!("missing details object for module {:?}", id))?;

        let details = match &id {
            ExplicitModuleId::Swift(_) => {
                let sw = details_obj
                    .get("swift")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| anyhow!("missing details.swift for {:?}", id))?;
                let mut swift_overlay_dependencies = Vec::new();
                if let Some(ov_arr) = sw
                    .get("swiftOverlayDependencies")
                    .and_then(JsonValue::as_array)
                {
                    for ov in ov_arr {
                        if let Ok(ov_id) = parse_module_id_json(ov) {
                            swift_overlay_dependencies.push(ov_id);
                        }
                    }
                }
                ExplicitModuleDetails::Swift {
                    module_interface_path: sw
                        .get("moduleInterfacePath")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    compiled_module_candidates: json_string_array(
                        sw.get("compiledModuleCandidates"),
                    ),
                    command_line: json_string_array(sw.get("commandLine")),
                    context_hash: sw
                        .get("contextHash")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    is_framework: sw
                        .get("isFramework")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false),
                    bridging_header: sw
                        .get("bridgingHeader")
                        .and_then(parse_bridging_header_json),
                    swift_overlay_dependencies,
                }
            }
            ExplicitModuleId::SwiftPrebuiltExternal(_) => {
                let sp = details_obj
                    .get("swiftPrebuiltExternal")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| anyhow!("missing details.swiftPrebuiltExternal for {:?}", id))?;
                let compiled_module_path = sp
                    .get("compiledModulePath")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| module_path.clone());
                ExplicitModuleDetails::SwiftPrebuiltExternal {
                    compiled_module_path,
                    is_framework: sp
                        .get("isFramework")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false),
                }
            }
            ExplicitModuleId::Clang(_) => {
                let cl = details_obj
                    .get("clang")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| anyhow!("missing details.clang for {:?}", id))?;
                ExplicitModuleDetails::Clang {
                    module_map_path: cl
                        .get("moduleMapPath")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    context_hash: cl
                        .get("contextHash")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    command_line: json_string_array(cl.get("commandLine")),
                }
            }
        };

        nodes.insert(
            id.clone(),
            ExplicitModuleNode {
                id,
                module_path,
                source_files,
                direct_dependencies,
                details,
            },
        );
        i += 2;
    }

    let main_id = ExplicitModuleId::Swift(main_module_name.clone());
    let main_node = nodes
        .get(&main_id)
        .ok_or_else(|| anyhow!("main module '{main_module_name}' missing from modules array"))?;

    let (main_command_line, main_bridging_header, main_overlays) = match &main_node.details {
        ExplicitModuleDetails::Swift {
            command_line,
            bridging_header,
            swift_overlay_dependencies,
            ..
        } => (
            command_line.clone(),
            bridging_header.clone(),
            swift_overlay_dependencies.clone(),
        ),
        _ => (Vec::new(), None, Vec::new()),
    };

    // Collect reachable dependency subgraph starting from main module's direct dependencies,
    // bridging header module dependencies, and Swift overlay dependencies.
    let mut root_deps: Vec<ExplicitModuleId> = main_node.direct_dependencies.clone();
    root_deps.extend(main_overlays);
    if let Some(ref bh) = main_bridging_header {
        for dep_name in &bh.module_dependencies {
            let cid = ExplicitModuleId::Clang(dep_name.clone());
            if nodes.contains_key(&cid) {
                root_deps.push(cid);
            }
        }
    }

    let mut reachable: BTreeSet<ExplicitModuleId> = BTreeSet::new();
    let mut queue: VecDeque<ExplicitModuleId> = VecDeque::new();
    for dep in root_deps {
        if dep != main_id && reachable.insert(dep.clone()) {
            queue.push_back(dep);
        }
    }
    while let Some(cur) = queue.pop_front() {
        let Some(node) = nodes.get(&cur) else {
            bail!("explicit module graph references unknown dependency {cur:?}");
        };
        for dep in &node.direct_dependencies {
            if *dep == main_id {
                bail!("cycle detected in explicit module graph involving main module '{main_module_name}'");
            }
            if reachable.insert(dep.clone()) {
                queue.push_back(dep.clone());
            }
        }
        if let ExplicitModuleDetails::Swift {
            swift_overlay_dependencies,
            ..
        } = &node.details
        {
            for ov in swift_overlay_dependencies {
                if *ov != main_id && nodes.contains_key(ov) && reachable.insert(ov.clone()) {
                    queue.push_back(ov.clone());
                }
            }
        }
    }

    // Deterministic Kahn topological sort over `reachable` with explicit cycle detection.
    let mut in_degree: BTreeMap<ExplicitModuleId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<ExplicitModuleId, Vec<ExplicitModuleId>> = BTreeMap::new();
    for id in &reachable {
        in_degree.insert(id.clone(), 0);
    }
    for id in &reachable {
        let node = &nodes[id];
        let mut unique_deps: BTreeSet<&ExplicitModuleId> =
            node.direct_dependencies.iter().collect();
        if let ExplicitModuleDetails::Swift {
            swift_overlay_dependencies,
            ..
        } = &node.details
        {
            for ov in swift_overlay_dependencies {
                if reachable.contains(ov) {
                    unique_deps.insert(ov);
                }
            }
        }
        for dep in unique_deps {
            if dep == id {
                bail!("self-cycle detected in explicit module graph at {id:?}");
            }
            if reachable.contains(dep) {
                *in_degree.entry(id.clone()).or_insert(0) += 1;
                dependents.entry(dep.clone()).or_default().push(id.clone());
            }
        }
    }

    let mut ready: BTreeSet<ExplicitModuleId> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut topo_order = Vec::with_capacity(reachable.len());
    while let Some(next) = ready.pop_first() {
        topo_order.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for ch in children {
                if let Some(deg) = in_degree.get_mut(ch) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(ch.clone());
                    }
                }
            }
        }
    }
    if topo_order.len() != reachable.len() {
        let stuck: Vec<String> = in_degree
            .iter()
            .filter(|&(_, &deg)| deg > 0)
            .map(|(id, _)| format!("{}:{}", id.kind_tag(), id.name()))
            .collect();
        bail!(
            "cycle detected in explicit module dependency graph among: {}",
            stuck.join(", ")
        );
    }

    Ok(ExplicitModuleGraph {
        main_module_name,
        main_command_line,
        main_bridging_header,
        nodes,
        topo_order,
    })
}
