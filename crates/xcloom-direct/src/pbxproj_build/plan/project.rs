//! `PbxProject` parse entry points (file, string, platform, confined) and target selection.

use super::*;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use xcloom_core::config::ApplePlatform;

impl PbxProject {
    pub fn parse_xcodeproj(xcodeproj_or_pbxproj: &Path, configuration: &str) -> Result<Self> {
        Self::parse_xcodeproj_with_sdk(xcodeproj_or_pbxproj, configuration, None)
    }

    pub fn parse_xcodeproj_with_sdk(
        xcodeproj_or_pbxproj: &Path,
        configuration: &str,
        sdk_version: Option<&str>,
    ) -> Result<Self> {
        Self::parse_xcodeproj_for_platform(
            xcodeproj_or_pbxproj,
            configuration,
            ApplePlatform::Ios,
            sdk_version,
        )
    }

    pub fn parse_xcodeproj_for_platform(
        xcodeproj_or_pbxproj: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
    ) -> Result<Self> {
        Self::parse_xcodeproj_for_platform_with_overrides(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            sdk_version,
            &BTreeMap::new(),
        )
    }

    pub fn parse_xcodeproj_for_platform_with_overrides(
        xcodeproj_or_pbxproj: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let pbxproj_path = if xcodeproj_or_pbxproj.file_name().and_then(|s| s.to_str())
            == Some("project.pbxproj")
        {
            xcodeproj_or_pbxproj.to_path_buf()
        } else {
            xcodeproj_or_pbxproj.join("project.pbxproj")
        };
        let source_root = pbxproj_path
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Self::parse_xcodeproj_for_platform_inner(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            sdk_version,
            extra_build_settings,
            &source_root,
            true,
        )
    }

    pub fn parse_xcodeproj_for_platform_confined(
        xcodeproj_or_pbxproj: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
        confine_root: &Path,
    ) -> Result<Self> {
        Self::parse_xcodeproj_for_platform_inner(
            xcodeproj_or_pbxproj,
            configuration,
            platform,
            sdk_version,
            extra_build_settings,
            confine_root,
            false,
        )
    }

    fn parse_xcodeproj_for_platform_inner(
        xcodeproj_or_pbxproj: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
        confine_root: &Path,
        allow_git_root_widen: bool,
    ) -> Result<Self> {
        let pbxproj_path = if xcodeproj_or_pbxproj.file_name().and_then(|s| s.to_str())
            == Some("project.pbxproj")
        {
            xcodeproj_or_pbxproj.to_path_buf()
        } else {
            xcodeproj_or_pbxproj.join("project.pbxproj")
        };
        let source_root = pbxproj_path
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        ensure_path_confined_to_source_root(&pbxproj_path, confine_root, "project.pbxproj")?;
        with_parsed_pbxproj_file_ref(&pbxproj_path, None, |root| {
            Self::parse_root_for_platform_inner(
                root,
                &source_root,
                confine_root,
                &pbxproj_path,
                configuration,
                platform,
                sdk_version,
                extra_build_settings,
                allow_git_root_widen,
            )
        })
    }

    pub fn parse_str(
        raw: &str,
        source_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
    ) -> Result<Self> {
        Self::parse_str_with_sdk(raw, source_root, pbxproj_path, configuration, None)
    }

    pub fn parse_str_with_sdk(
        raw: &str,
        source_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
        sdk_version: Option<&str>,
    ) -> Result<Self> {
        Self::parse_str_for_platform(
            raw,
            source_root,
            pbxproj_path,
            configuration,
            ApplePlatform::Ios,
            sdk_version,
        )
    }

    pub fn parse_str_for_platform(
        raw: &str,
        source_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
    ) -> Result<Self> {
        Self::parse_str_for_platform_with_overrides(
            raw,
            source_root,
            pbxproj_path,
            configuration,
            platform,
            sdk_version,
            &BTreeMap::new(),
        )
    }

    pub fn parse_str_for_platform_with_overrides(
        raw: &str,
        source_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
    ) -> Result<Self> {
        Self::parse_str_for_platform_inner(
            raw,
            source_root,
            source_root,
            pbxproj_path,
            configuration,
            platform,
            sdk_version,
            extra_build_settings,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn parse_str_for_platform_confined(
        raw: &str,
        source_root: &Path,
        confine_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
    ) -> Result<Self> {
        Self::parse_str_for_platform_inner(
            raw,
            source_root,
            confine_root,
            pbxproj_path,
            configuration,
            platform,
            sdk_version,
            extra_build_settings,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_str_for_platform_inner(
        raw: &str,
        source_root: &Path,
        confine_root: &Path,
        pbxproj_path: &Path,
        configuration: &str,
        platform: ApplePlatform,
        sdk_version: Option<&str>,
        extra_build_settings: &BTreeMap<String, String>,
        allow_git_root_widen: bool,
    ) -> Result<Self> {
        let root = parse_pbxproj_root_ref_with_plutil_fallback(raw, Some(pbxproj_path), None)?;
        Self::parse_root_for_platform_inner(
            &root,
            source_root,
            confine_root,
            pbxproj_path,
            configuration,
            platform,
            sdk_version,
            extra_build_settings,
            allow_git_root_widen,
        )
    }

    pub fn select_application_target(&self, name_hint: Option<&str>) -> Result<&ResolvedPbxTarget> {
        if let Some(hint) = name_hint.filter(|s| !s.trim().is_empty()) {
            if let Some(t) = self
                .targets
                .iter()
                .find(|t| t.product_type == "com.apple.product-type.application" && t.name == hint)
                .or_else(|| {
                    self.targets.iter().find(|t| {
                        t.product_type == "com.apple.product-type.application"
                            && t.product_name == hint
                    })
                })
                .or_else(|| {
                    self.targets
                        .iter()
                        .find(|t| !t.is_aggregate() && t.name == hint)
                })
                .or_else(|| {
                    self.targets
                        .iter()
                        .find(|t| !t.is_aggregate() && t.product_name == hint)
                })
                .or_else(|| self.targets.iter().find(|t| t.name == hint))
                .or_else(|| self.targets.iter().find(|t| t.product_name == hint))
            {
                return Ok(t);
            }
            bail!(
                "target '{hint}' not found in {} (available: {})",
                self.pbxproj_path.display(),
                self.targets
                    .iter()
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        self.targets
            .iter()
            .find(|t| t.product_type == "com.apple.product-type.application")
            .or_else(|| self.targets.iter().find(|t| !t.is_aggregate()))
            .or_else(|| self.targets.first())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no PBXNativeTarget found in {}",
                    self.pbxproj_path.display()
                )
            })
    }

    /// Select one or more `com.apple.product-type.bundle.unit-test` targets for `scheme_or_target`.
    /// When `testable_names` (from `.xcscheme` `<TestableReference>`) is non-empty, those targets
    /// are selected first; otherwise matches by explicit test target name, targets depending on or
    /// hosted by the named app target, or all unit-test targets in the project.
    pub fn select_unit_test_targets(
        &self,
        name_hint: Option<&str>,
        testable_names: &[String],
    ) -> Vec<&ResolvedPbxTarget> {
        let unit_tests: Vec<&ResolvedPbxTarget> =
            self.targets.iter().filter(|t| t.is_unit_test()).collect();
        if unit_tests.is_empty() {
            return Vec::new();
        }
        if !testable_names.is_empty() {
            let matched: Vec<&ResolvedPbxTarget> = unit_tests
                .iter()
                .copied()
                .filter(|t| {
                    testable_names
                        .iter()
                        .any(|n| t.name == *n || t.product_name == *n)
                })
                .collect();
            if !matched.is_empty() {
                return matched;
            }
        }
        if let Some(hint) = name_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let exact: Vec<&ResolvedPbxTarget> = unit_tests
                .iter()
                .copied()
                .filter(|t| t.name == hint || t.product_name == hint)
                .collect();
            if !exact.is_empty() {
                return exact;
            }
            // Scheme often names the host application target (e.g. "MyApp") while the unit tests
            // live in a target depending on it or setting TEST_HOST for it (e.g. "MyAppTests").
            if let Some(app_t) = self
                .targets
                .iter()
                .find(|t| t.name == hint || t.product_name == hint)
            {
                let linked: Vec<&ResolvedPbxTarget> = unit_tests
                    .iter()
                    .copied()
                    .filter(|t| {
                        t.dependency_target_ids.contains(&app_t.id)
                            || self
                                .resolve_host_app_target_for_test(t)
                                .is_some_and(|h| h.id == app_t.id)
                            || t.name.starts_with(&app_t.name)
                    })
                    .collect();
                if !linked.is_empty() {
                    return linked;
                }
            }
        }
        unit_tests
    }

    /// Select `com.apple.product-type.bundle.ui-testing` targets scoped to `scheme_or_target`.
    /// When `testable_names` (from `.xcscheme` `<TestableReference>`) is non-empty, only UI-test
    /// targets listed in `testable_names` are returned.
    pub fn select_ui_test_targets(
        &self,
        name_hint: Option<&str>,
        testable_names: &[String],
    ) -> Vec<&ResolvedPbxTarget> {
        let ui_tests: Vec<&ResolvedPbxTarget> =
            self.targets.iter().filter(|t| t.is_ui_test()).collect();
        if ui_tests.is_empty() {
            return Vec::new();
        }
        if !testable_names.is_empty() {
            return ui_tests
                .into_iter()
                .filter(|t| {
                    testable_names
                        .iter()
                        .any(|n| t.name == *n || t.product_name == *n)
                })
                .collect();
        }
        if let Some(hint) = name_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let exact: Vec<&ResolvedPbxTarget> = ui_tests
                .iter()
                .copied()
                .filter(|t| t.name == hint || t.product_name == hint)
                .collect();
            if !exact.is_empty() {
                return exact;
            }
            if let Some(named_t) = self
                .targets
                .iter()
                .find(|t| t.name == hint || t.product_name == hint)
            {
                return ui_tests
                    .into_iter()
                    .filter(|t| {
                        t.dependency_target_ids.contains(&named_t.id)
                            || t.build_settings
                                .get("TEST_TARGET_NAME")
                                .is_some_and(|n| n == &named_t.name || n == &named_t.product_name)
                            || self
                                .resolve_host_app_target_for_test(t)
                                .is_some_and(|h| h.id == named_t.id)
                            || t.name.starts_with(&named_t.name)
                    })
                    .collect();
            }
        }
        ui_tests
    }

    /// Resolve the host application target referenced by `TEST_HOST` / `BUNDLE_LOADER` on a unit
    /// test target (e.g. `$(BUILT_PRODUCTS_DIR)/MyApp.app/MyApp`), if any.
    ///
    /// When a multiplatform project declares multiple application targets sharing `PRODUCT_NAME`
    /// (for example macOS `NetNewsWire` and iOS `NetNewsWire-iOS`, both producing `NetNewsWire.app`),
    /// disambiguate candidates by:
    /// 1. `PBXProject.attributes.TargetAttributes[<test_target_id>].TestTargetID`
    /// 2. Explicit `PBXTargetDependency` (`test_target.dependency_target_ids`)
    /// 3. Target platform compatibility (`SUPPORTED_PLATFORMS` / `SDKROOT`)
    /// 4. `TEST_HOST` bundle layout (`.app/Contents/MacOS/` vs flat `.app/<exec>`)
    ///
    /// Falls back to declaration order when none of the above narrows the candidates.
    pub fn resolve_host_app_target_for_test<'a>(
        &'a self,
        test_target: &ResolvedPbxTarget,
    ) -> Option<&'a ResolvedPbxTarget> {
        let raw_host = test_target
            .build_settings
            .get("TEST_HOST")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                test_target
                    .build_settings
                    .get("BUNDLE_LOADER")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty() && !s.contains("$(TEST_HOST)"))
            });
        let raw = raw_host?;
        let expanded = substitute_build_variables(raw, &test_target.build_settings);

        let is_macos_bundle_path = expanded.contains(".app/Contents/MacOS/");
        let is_flat_app_path = !is_macos_bundle_path
            && expanded.split_once(".app/").is_some_and(|(_, after)| {
                !after.is_empty() && !after.starts_with("$(") && !after.starts_with("${")
            });
        let test_families = target_platform_families(test_target);
        let explicit_test_target_id = self
            .test_target_ids
            .get(&test_target.id)
            .map(String::as_str);

        let pick_best = |candidates: Vec<&'a ResolvedPbxTarget>| -> Option<&'a ResolvedPbxTarget> {
            if candidates.len() <= 1 {
                return candidates.into_iter().next();
            }
            if let Some(tid) = explicit_test_target_id
                && let Some(app) = candidates.iter().copied().find(|t| t.id == tid)
            {
                return Some(app);
            }
            let dep_matches: Vec<&ResolvedPbxTarget> = candidates
                .iter()
                .copied()
                .filter(|t| test_target.dependency_target_ids.contains(&t.id))
                .collect();
            let pool = if !dep_matches.is_empty() {
                if dep_matches.len() == 1 {
                    return Some(dep_matches[0]);
                }
                dep_matches
            } else {
                candidates
            };
            if let Some(ref want) = test_families {
                let plat_matches: Vec<&ResolvedPbxTarget> = pool
                    .iter()
                    .copied()
                    .filter(|t| {
                        target_platform_families(t)
                            .is_none_or(|fams| fams.iter().any(|f| want.contains(f)))
                    })
                    .collect();
                if plat_matches.len() == 1 {
                    return Some(plat_matches[0]);
                }
                if !plat_matches.is_empty() {
                    if let Some(by_layout) =
                        pick_by_bundle_layout(&plat_matches, is_macos_bundle_path, is_flat_app_path)
                    {
                        return Some(by_layout);
                    }
                    return Some(plat_matches[0]);
                }
            }
            if let Some(by_layout) =
                pick_by_bundle_layout(&pool, is_macos_bundle_path, is_flat_app_path)
            {
                return Some(by_layout);
            }
            pool.into_iter().next()
        };

        // Look for `<AppName>.app` segment inside TEST_HOST / BUNDLE_LOADER.
        for comp in expanded.split('/') {
            if let Some(app_stem) = comp.strip_suffix(".app") {
                let candidates: Vec<&ResolvedPbxTarget> = self
                    .targets
                    .iter()
                    .filter(|t| {
                        t.product_type == "com.apple.product-type.application"
                            && (t.product_name == app_stem || t.name == app_stem)
                    })
                    .collect();
                if let Some(app) = pick_best(candidates) {
                    return Some(app);
                }
            }
        }
        if let Some(leaf) = expanded.rsplit('/').next().filter(|s| !s.is_empty()) {
            let candidates: Vec<&ResolvedPbxTarget> = self
                .targets
                .iter()
                .filter(|t| {
                    t.product_type == "com.apple.product-type.application"
                        && (t.product_name == leaf || t.name == leaf)
                })
                .collect();
            if let Some(app) = pick_best(candidates) {
                return Some(app);
            }
        }
        if let Some(tid) = explicit_test_target_id
            && let Some(app) = self
                .targets
                .iter()
                .find(|t| t.id == tid && t.product_type == "com.apple.product-type.application")
        {
            return Some(app);
        }
        None
    }

    /// Ids of `roots`, the `TEST_HOST` app of each root that is a test bundle, and every target
    /// they depend on: the targets one build touches.
    pub fn build_graph_ids(&self, roots: &[&ResolvedPbxTarget]) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let hosts: Vec<&ResolvedPbxTarget> = roots
            .iter()
            .filter_map(|r| self.resolve_host_app_target_for_test(r))
            .collect();
        for root in roots.iter().chain(hosts.iter()) {
            out.insert(root.id.clone());
            if let Ok(order) = self.topological_build_order(&root.id) {
                out.extend(order.iter().map(|t| t.id.clone()));
            }
        }
        out
    }

    /// Return topological dependency build order ending with `root_target_id`.
    pub fn topological_build_order<'a>(
        &'a self,
        root_target_id: &str,
    ) -> Result<Vec<&'a ResolvedPbxTarget>> {
        let by_id: BTreeMap<&'a str, &'a ResolvedPbxTarget> =
            self.targets.iter().map(|t| (t.id.as_str(), t)).collect();
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut order = Vec::new();

        fn dfs<'a>(
            tid: &str,
            by_id: &BTreeMap<&'a str, &'a ResolvedPbxTarget>,
            visiting: &mut BTreeSet<String>,
            visited: &mut BTreeSet<String>,
            order: &mut Vec<&'a ResolvedPbxTarget>,
        ) -> Result<()> {
            if visited.contains(tid) {
                return Ok(());
            }
            if !visiting.insert(tid.to_string()) {
                bail!("cyclic target dependency detected involving '{tid}'");
            }
            if let Some(&target) = by_id.get(tid) {
                for dep in &target.dependency_target_ids {
                    dfs(dep.as_str(), by_id, visiting, visited, order)?;
                }
                visited.insert(tid.to_string());
                order.push(target);
            }
            visiting.remove(tid);
            Ok(())
        }

        dfs(
            root_target_id,
            &by_id,
            &mut visiting,
            &mut visited,
            &mut order,
        )?;
        Ok(order)
    }
}

/// Platform families declared by a target's `SUPPORTED_PLATFORMS` or `SDKROOT` (`None` when
/// neither setting constrains the target to a specific family, e.g. `SDKROOT = auto` or unset).
fn target_platform_families(
    target: &ResolvedPbxTarget,
) -> Option<BTreeSet<crate::pbxproj_build::platform_family::PlatformFamily>> {
    crate::pbxproj_build::platform_family::target_settings_platform_families(&target.build_settings)
}

fn pick_by_bundle_layout<'a>(
    candidates: &[&'a ResolvedPbxTarget],
    is_macos_bundle_path: bool,
    is_flat_app_path: bool,
) -> Option<&'a ResolvedPbxTarget> {
    use crate::pbxproj_build::platform_family::PlatformFamily;

    if is_macos_bundle_path {
        candidates.iter().copied().find(|t| {
            target_platform_families(t).is_some_and(|fams| fams.contains(&PlatformFamily::MacOs))
        })
    } else if is_flat_app_path {
        candidates
            .iter()
            .copied()
            .find(|t| {
                target_platform_families(t)
                    .is_some_and(|fams| !fams.is_empty() && !fams.contains(&PlatformFamily::MacOs))
            })
            .or_else(|| {
                candidates.iter().copied().find(|t| {
                    target_platform_families(t)
                        .is_some_and(|fams| fams.iter().any(|&f| f != PlatformFamily::MacOs))
                })
            })
    } else {
        None
    }
}
