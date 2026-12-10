//! `INFOPLIST_PREPROCESS = YES`: the target's Info.plist goes through the C preprocessor before
//! anything reads it, as Xcode's Cpp.xcspec tool runs it:
//! `cc -E -P -x c -Wno-trigraphs <in> -target <triple> -isysroot <sdk> -D<def>... -include
//! <INFOPLIST_PREFIX_HEADER> <INFOPLIST_OTHER_PREPROCESSOR_FLAGS> -o <out>`
//! (`-F$(BUILT_PRODUCTS_DIR)` is left out: the engine has no shared products directory, and a
//! plist cannot include a framework header).
//!
//! The preprocessed file replaces the target's `infoplist_file` for the rest of the build, so
//! every reader and digest sees its contents. The source plist and the prefix header stay
//! receipt inputs ([`receipt_inputs`]). The output is rewritten only when its bytes change, so an
//! unchanged plist keeps its stamp and the build receipt can still match.

use super::toolchain::{
    direct_command_with_sandbox, macos_direct_target_arch, macos_direct_target_triple_for_arch,
    validate_direct_flags_with_policy, MacosDirectToolchain,
};
use crate::pbxproj_build::setting_values::{self, has_unresolved};
use crate::pbxproj_build::{ensure_path_confined_to_source_root, PbxProject};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Build setting recording the source plist of a preprocessed `infoplist_file`.
pub(crate) const PREPROCESSED_FROM_KEY: &str = "XCLOOM_INFOPLIST_PREPROCESSED_FROM";

pub(crate) fn preprocess_enabled(settings: &BTreeMap<String, String>) -> bool {
    setting_values::boolean_opt(settings, "INFOPLIST_PREPROCESS") == Some(true)
}

fn list_setting(settings: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    setting_values::list(settings, key)
}

/// `INFOPLIST_PREFIX_HEADER` resolved under the project directory, when set.
pub(crate) fn prefix_header(
    settings: &BTreeMap<String, String>,
    source_root: &Path,
) -> Option<PathBuf> {
    let raw = setting_values::scalar(settings, "INFOPLIST_PREFIX_HEADER")?;
    let p = Path::new(&raw);
    Some(if p.is_absolute() {
        p.to_path_buf()
    } else {
        source_root.join(p)
    })
}

/// Values the preprocessing cannot use: an `INFOPLIST_PREPROCESS` that is not a boolean and,
/// when it is on, a prefix header, definition or flag that names an unknown setting.
pub(crate) fn issues(settings: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match setting_values::boolean(settings, "INFOPLIST_PREPROCESS") {
        Err(v) => out.push(("INFOPLIST_PREPROCESS".to_string(), v)),
        Ok(Some(true)) => {
            if let Some(v) = setting_values::scalar(settings, "INFOPLIST_PREFIX_HEADER")
                && has_unresolved(&v)
            {
                out.push(("INFOPLIST_PREFIX_HEADER".into(), v));
            }
            for k in [
                "INFOPLIST_PREPROCESSOR_DEFINITIONS",
                "INFOPLIST_OTHER_PREPROCESSOR_FLAGS",
            ] {
                if let Some(v) = list_setting(settings, k)
                    .into_iter()
                    .find(|w| has_unresolved(w))
                {
                    out.push((k.to_string(), v));
                }
            }
        }
        Ok(_) => {}
    }
    out
}

/// The preprocessor arguments (after the `clang` binary) for `input` to `output`.
pub(crate) fn preprocess_args(
    settings: &BTreeMap<String, String>,
    triple: &str,
    sdk: &Path,
    input: &Path,
    output: &Path,
    prefix: Option<&Path>,
) -> Vec<String> {
    let mut args: Vec<String> = ["-E", "-P", "-x", "c", "-Wno-trigraphs"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.push(input.display().to_string());
    args.extend([
        "-target".to_string(),
        triple.to_string(),
        "-isysroot".to_string(),
        sdk.display().to_string(),
    ]);
    for d in list_setting(settings, "INFOPLIST_PREPROCESSOR_DEFINITIONS") {
        args.push(format!("-D{d}"));
    }
    if let Some(p) = prefix {
        args.push("-include".into());
        args.push(p.display().to_string());
    }
    args.extend(list_setting(settings, "INFOPLIST_OTHER_PREPROCESSOR_FLAGS"));
    args.push("-o".into());
    args.push(output.display().to_string());
    args
}

/// Files a preprocessed target's Info.plist depends on besides its build settings.
pub(crate) fn receipt_inputs(
    settings: &BTreeMap<String, String>,
    source_root: &Path,
) -> Vec<PathBuf> {
    let Some(src) = settings.get(PREPROCESSED_FROM_KEY) else {
        return Vec::new();
    };
    let mut out = vec![PathBuf::from(src)];
    out.extend(prefix_header(settings, source_root));
    out
}

/// What [`preprocess_info_plists`] runs commands with.
pub(super) struct PreprocessEnv<'a> {
    pub(super) tc: &'a MacosDirectToolchain,
    pub(super) work_dir: &'a Path,
    /// Where the prefix header may live: the project directory, or the trusted repository root
    /// of a monorepo (`../Shared/plist-prefix.h`).
    pub(super) confine_root: &'a Path,
    pub(super) sandbox: Option<&'a crate::sandbox::CommandSandbox>,
    pub(super) flag_policy: Option<&'a crate::flag_policy::FlagPathPolicy>,
}

/// Subset of `target_ids` whose transitive target dependencies include a `PBXAggregateTarget`
/// or `PBXLegacyTarget`. These targets must run `INFOPLIST_PREPROCESS` only after those
/// aggregate/legacy script targets execute so generated prefix headers (for example `version.h`)
/// exist.
pub(super) fn target_ids_depending_on_script_targets(
    proj: &PbxProject,
    target_ids: &BTreeSet<String>,
) -> BTreeSet<String> {
    let by_id: BTreeMap<&str, &crate::pbxproj_build::ResolvedPbxTarget> =
        proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    let mut deferred = BTreeSet::new();
    for tid in target_ids {
        let mut stack: Vec<&str> = by_id
            .get(tid.as_str())
            .map(|t| t.dependency_target_ids.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut depends_on_script_target = false;
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur) {
                continue;
            }
            let Some(dep) = by_id.get(cur) else {
                continue;
            };
            if dep.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE
                || dep.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
            {
                depends_on_script_target = true;
                break;
            }
            for next in &dep.dependency_target_ids {
                stack.push(next.as_str());
            }
        }
        if depends_on_script_target {
            deferred.insert(tid.clone());
        }
    }
    deferred
}

/// Preprocess a single target's Info.plist in place when `INFOPLIST_PREPROCESS = YES` and it has
/// not already been preprocessed.
pub(super) fn preprocess_target_info_plist(
    t: &mut crate::pbxproj_build::ResolvedPbxTarget,
    source_root: &Path,
    env: &PreprocessEnv<'_>,
) -> Result<()> {
    if !preprocess_enabled(&t.build_settings)
        || t.build_settings.contains_key(PREPROCESSED_FROM_KEY)
    {
        return Ok(());
    }
    let Some(src) = t.infoplist_file.clone().filter(|p| p.is_file()) else {
        return Ok(());
    };
    if let Some((k, v)) = issues(&t.build_settings).into_iter().next() {
        bail!(
            "{k} = {v} of target '{}' names a build setting the engine does not know",
            t.name
        );
    }
    let prefix = prefix_header(&t.build_settings, source_root);
    if let Some(ref p) = prefix {
        ensure_path_confined_to_source_root(p, env.confine_root, "INFOPLIST_PREFIX_HEADER")?;
    }
    let other = list_setting(&t.build_settings, "INFOPLIST_OTHER_PREPROCESSOR_FLAGS");
    validate_direct_flags_with_policy(
        &other,
        crate::flag_policy::FlagDialect::Clang,
        source_root,
        env.flag_policy,
        "INFOPLIST_OTHER_PREPROCESSOR_FLAGS",
    )?;
    let arch = macos_direct_target_arch(env.tc.platform, &t.build_settings);
    let triple = macos_direct_target_triple_for_arch(env.tc.platform, &arch, &t.deployment_target);
    let dir = env.work_dir.join("infoplist-preprocess").join(&t.id);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let out = dir.join("Info.plist");
    let tmp = dir.join("Info.plist.next");
    let args = preprocess_args(
        &t.build_settings,
        &triple,
        &env.tc.sdk_path,
        &src,
        &tmp,
        prefix.as_deref(),
    );
    let res = direct_command_with_sandbox(
        &env.tc.clang_bin,
        &args,
        Some(source_root),
        env.tc,
        env.sandbox,
    )
    .output()
    .with_context(|| format!("running the C preprocessor on {}", src.display()))?;
    if !res.status.success() {
        let _ = fs::remove_file(&tmp);
        bail!(
            "preprocessing Info.plist {} of target '{}' failed (INFOPLIST_PREPROCESS = YES): {}",
            src.display(),
            t.name,
            String::from_utf8_lossy(&res.stderr).trim()
        );
    }
    let next = fs::read(&tmp).with_context(|| format!("reading {}", tmp.display()))?;
    if fs::read(&out).ok().as_deref() == Some(next.as_slice()) {
        let _ = fs::remove_file(&tmp);
    } else {
        fs::rename(&tmp, &out).with_context(|| format!("writing {}", out.display()))?;
    }
    t.build_settings
        .insert(PREPROCESSED_FROM_KEY.to_string(), src.display().to_string());
    t.infoplist_file = Some(out);
    Ok(())
}

/// Preprocess the Info.plist of each target of the build (`target_ids`, see
/// `PbxProject::build_graph_ids`) that sets `INFOPLIST_PREPROCESS = YES`.
pub(super) fn preprocess_info_plists(
    proj: &mut PbxProject,
    target_ids: &BTreeSet<String>,
    env: &PreprocessEnv<'_>,
) -> Result<()> {
    let source_root = proj.source_root.clone();
    for t in &mut proj.targets {
        if !target_ids.contains(&t.id) {
            continue;
        }
        preprocess_target_info_plist(t, &source_root, env)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_follow_cpp_xcspec_and_receipt_tracks_the_sources() {
        let mut s: BTreeMap<String, String> = [
            ("INFOPLIST_PREPROCESS", "YES"),
            (
                "INFOPLIST_PREPROCESSOR_DEFINITIONS",
                "$(inherited) FLAVOR=$(FLAV) DEBUG",
            ),
            ("FLAV", "beta"),
            ("INFOPLIST_PREFIX_HEADER", "Config/plist-prefix.h"),
            ("INFOPLIST_OTHER_PREPROCESSOR_FLAGS", "-traditional"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
        let root = Path::new("/P");
        let prefix = prefix_header(&s, root);
        assert_eq!(
            prefix.as_deref(),
            Some(Path::new("/P/Config/plist-prefix.h"))
        );
        let args = preprocess_args(
            &s,
            "arm64-apple-ios17.0-simulator",
            Path::new("/SDK"),
            Path::new("/P/Info.plist"),
            Path::new("/W/Info.plist"),
            prefix.as_deref(),
        );
        assert_eq!(
            args,
            [
                "-E",
                "-P",
                "-x",
                "c",
                "-Wno-trigraphs",
                "/P/Info.plist",
                "-target",
                "arm64-apple-ios17.0-simulator",
                "-isysroot",
                "/SDK",
                "-DFLAVOR=beta",
                "-DDEBUG",
                "-include",
                "/P/Config/plist-prefix.h",
                "-traditional",
                "-o",
                "/W/Info.plist"
            ]
        );
        assert!(receipt_inputs(&s, root).is_empty());
        s.insert(PREPROCESSED_FROM_KEY.into(), "/P/Info.plist".into());
        assert_eq!(
            receipt_inputs(&s, root),
            [
                PathBuf::from("/P/Info.plist"),
                PathBuf::from("/P/Config/plist-prefix.h")
            ]
        );
    }

    #[test]
    fn defers_targets_with_direct_or_transitive_aggregate_dependencies() {
        let mk = |id: &str, ptype: &str, deps: &[&str]| crate::pbxproj_build::ResolvedPbxTarget {
            id: id.into(),
            name: id.into(),
            product_name: id.into(),
            module_name: id.into(),
            bundle_id: format!("io.xcloom.{id}"),
            product_type: ptype.into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: false,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            prefix_header: None,
            modulemap_file: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            build_settings: BTreeMap::new(),
            sources: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            header_search_dirs: Vec::new(),
            system_frameworks: Vec::new(),
            weak_system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            xcframeworks: Vec::new(),
            dependency_target_ids: deps.iter().map(|s| (*s).to_string()).collect(),
            dep_embed_subdirs: BTreeMap::new(),
            dep_keep_headers: Vec::new(),
            swift_package_products: Vec::new(),
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            shell_script_phases: Vec::new(),
            settings_diagnostics: Vec::new(),
        };
        let proj = PbxProject {
            pbxproj_path: PathBuf::from("/P/Demo.xcodeproj/project.pbxproj"),
            source_root: PathBuf::from("/P"),
            available_configurations: vec!["Debug".into()],
            targets: vec![
                mk("AGG", crate::unsupported::PRODUCT_TYPE_AGGREGATE, &[]),
                mk("LIB", "com.apple.product-type.library.static", &[]),
                mk("FW", "com.apple.product-type.framework", &["AGG"]),
                mk("APP", "com.apple.product-type.application", &["FW", "LIB"]),
            ],
            local_spm_packages: Vec::new(),
            remote_spm_packages: Vec::new(),
            unsupported_inputs: Vec::new(),
            cocoapods_pods_root: None,
            sync_group_roots: Vec::new(),
            recursive_header_roots: Vec::new(),
            test_target_ids: BTreeMap::new(),
        };
        let all: BTreeSet<String> = ["AGG", "LIB", "FW", "APP"]
            .into_iter()
            .map(String::from)
            .collect();
        let deferred = target_ids_depending_on_script_targets(&proj, &all);
        assert!(
            deferred.contains("FW"),
            "direct dependent of aggregate must defer"
        );
        assert!(
            deferred.contains("APP"),
            "transitive dependent of aggregate must defer"
        );
        assert!(
            !deferred.contains("LIB"),
            "independent library should preprocess eagerly"
        );
        assert!(
            !deferred.contains("AGG"),
            "aggregate target itself has no Info.plist to defer"
        );
    }
}
