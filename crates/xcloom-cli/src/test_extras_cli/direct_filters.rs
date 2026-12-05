//! Direct Engine `.xctest` / Swift Testing bundle filter planning and target-alias validation.

use super::{looks_like_swift_testing_id, normalize_test_identifier};
use anyhow::{bail, Result};
use std::collections::BTreeSet;

/// Per-bundle capabilities supplied to [`plan_direct_bundle_filters`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectBundleMeta {
    pub(crate) stem: String,
    pub(crate) target_name: String,
    pub(crate) module_name: String,
    pub(crate) uses_xctest: bool,
    pub(crate) uses_swift_testing: bool,
    pub(crate) has_test_host: bool,
}

impl DirectBundleMeta {
    fn aliases(&self) -> (&str, &str, &str) {
        (
            self.stem.as_str(),
            self.target_name.as_str(),
            self.module_name.as_str(),
        )
    }

    fn matches_filter_target(&self, raw: &str) -> bool {
        xcloom_direct::filter_matches_target_aliases(raw, self.aliases())
    }

    fn matches_exact_first_segment(&self, raw: &str) -> bool {
        let Some(first) = xcloom_direct::filter_first_path_segment(raw) else {
            return false;
        };
        (!self.stem.is_empty() && first == self.stem)
            || (!self.target_name.is_empty() && first == self.target_name)
            || (!self.module_name.is_empty() && first == self.module_name)
    }

    fn rewrite_module_prefix(&self, norm: &str, segs: &[&str]) -> String {
        let mod_name = if !self.module_name.trim().is_empty() {
            self.module_name.trim()
        } else {
            self.stem.trim()
        };
        if segs.len() >= 2 && !mod_name.is_empty() && segs[0] != mod_name {
            format!("{mod_name}/{}", segs[1..].join("/"))
        } else {
            norm.to_string()
        }
    }
}

/// Per-bundle execution decision for Direct Engine (`Agents/xctest` + cached Swift Testing runner
/// or injected `TEST_HOST` Swift Testing dylib).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DirectBundleFilterPlan {
    Skip,
    RunAll {
        diagnostic: Option<String>,
    },
    Filtered {
        xctest_spec: Option<String>,
        swift_testing_filters: Vec<String>,
        diagnostic: Option<String>,
    },
    /// A requested Swift Testing filter cannot be enforced on this bundle (for example when
    /// `Testing.framework` runner/inject support is missing). Refusing with an error prevents a
    /// silent unfiltered run from reporting a false pass.
    Unsupported {
        reason: String,
    },
}

/// Scope canonical filters to matching `.xctest` bundles for Direct Engine execution.
///
/// - `XCTestCase` IDs (`<Target>/<Class>/<method>`) run ONLY `<Target>.xctest` with `-XCTest`.
/// - Swift Testing (`@Test`) IDs run ONLY the matching `@Test` case(s) via XCLoom's cached native
///   Swift Testing runner (`Testing.__swiftPMEntryPoint --filter <regex>`) on unhosted bundles or
///   via `libXCLoomSwiftTestingInject.dylib` on `TEST_HOST`-hosted bundles.
/// - When Swift Testing filtering is unavailable for a bundle, returns
///   [`DirectBundleFilterPlan::Unsupported`] rather than silently running the full bundle.
/// - Mixed retries containing both `XCTestCase` and `@Test` IDs in the same bundle run both
///   filtered slices without forcing an unfiltered target run.
pub(crate) fn plan_direct_bundle_filters(
    bundles: &[DirectBundleMeta],
    filters: &[String],
    swift_testing_ids: &BTreeSet<String>,
    has_swift_testing_runner: bool,
    has_swift_testing_inject: bool,
) -> Vec<DirectBundleFilterPlan> {
    if filters.is_empty() {
        return bundles
            .iter()
            .map(|_| DirectBundleFilterPlan::RunAll { diagnostic: None })
            .collect();
    }

    #[derive(Default)]
    struct BundleAcc {
        matched: bool,
        run_all: bool,
        xctest_specs: Vec<String>,
        swift_testing_filters: Vec<String>,
        diagnostics: Vec<String>,
        unsupported_reasons: Vec<String>,
    }

    let mut accs: Vec<BundleAcc> = (0..bundles.len()).map(|_| BundleAcc::default()).collect();
    let find_bundle = |raw_or_seg: &str| {
        bundles
            .iter()
            .position(|b| b.matches_filter_target(raw_or_seg))
    };
    let can_filter_st = |b: &DirectBundleMeta| {
        b.uses_swift_testing
            && if b.has_test_host {
                has_swift_testing_inject
            } else {
                has_swift_testing_runner
            }
    };

    let push_st_or_fail = |idx: usize,
                           norm: &str,
                           bare: bool,
                           bundles: &[DirectBundleMeta],
                           accs: &mut [BundleAcc]| {
        let b = &bundles[idx];
        accs[idx].matched = true;
        if can_filter_st(b) {
            let regex = xcloom_direct::format_swift_testing_filter_regex(norm);
            if !regex.is_empty() && !accs[idx].swift_testing_filters.contains(&regex) {
                accs[idx].swift_testing_filters.push(regex);
            }
        } else {
            let msg = if bare {
                format!(
                    "Direct Engine cannot filter bare Swift Testing case '{norm}' in '{}' because Testing.framework runner support is unavailable; pass --engine xcodebuild",
                    b.stem
                )
            } else {
                format!(
                    "Direct Engine cannot filter Swift Testing case '{norm}' in '{}' because Testing.framework runner support is unavailable; pass --engine xcodebuild",
                    b.stem
                )
            };
            if !accs[idx].unsupported_reasons.contains(&msg) {
                accs[idx].unsupported_reasons.push(msg);
            }
        }
    };

    for raw in filters {
        let raw_trimmed = raw.trim();
        let norm = if bundles
            .iter()
            .any(|b| b.matches_exact_first_segment(raw_trimmed))
        {
            raw_trimmed.to_string()
        } else {
            normalize_test_identifier(raw_trimmed)
        };
        if norm.is_empty() {
            continue;
        }
        let is_st = swift_testing_ids.contains(&norm) || looks_like_swift_testing_id(&norm);
        let segs: Vec<&str> = norm
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            continue;
        }

        if is_st {
            if let Some(idx) = find_bundle(&norm) {
                let st_id = bundles[idx].rewrite_module_prefix(&norm, &segs);
                push_st_or_fail(idx, &st_id, false, bundles, &mut accs);
            } else {
                let any_st_bundle = bundles.iter().any(|b| b.uses_swift_testing);
                for idx in 0..bundles.len() {
                    if any_st_bundle && !bundles[idx].uses_swift_testing {
                        continue;
                    }
                    push_st_or_fail(idx, &norm, true, bundles, &mut accs);
                }
            }
            continue;
        }

        match segs.len() {
            1 => {
                if let Some(idx) = find_bundle(&norm) {
                    accs[idx].matched = true;
                    accs[idx].run_all = true;
                } else {
                    for idx in 0..bundles.len() {
                        let b = &bundles[idx];
                        accs[idx].matched = true;
                        if b.uses_xctest {
                            let s = segs[0].to_string();
                            if !accs[idx].xctest_specs.contains(&s) {
                                accs[idx].xctest_specs.push(s);
                            }
                        }
                        if can_filter_st(b) {
                            let regex = xcloom_direct::format_swift_testing_filter_regex(segs[0]);
                            if !regex.is_empty()
                                && !accs[idx].swift_testing_filters.contains(&regex)
                            {
                                accs[idx].swift_testing_filters.push(regex);
                            }
                        } else if b.uses_swift_testing && !b.uses_xctest {
                            push_st_or_fail(idx, &norm, true, bundles, &mut accs);
                        }
                    }
                }
            }
            2 => {
                if let Some(idx) = find_bundle(&norm) {
                    let b = &bundles[idx];
                    accs[idx].matched = true;
                    if b.uses_xctest {
                        let cls = segs[1].to_string();
                        if !accs[idx].xctest_specs.contains(&cls) {
                            accs[idx].xctest_specs.push(cls);
                        }
                    }
                    if can_filter_st(b) {
                        let st_id = b.rewrite_module_prefix(&norm, &segs);
                        let regex = xcloom_direct::format_swift_testing_filter_regex(&st_id);
                        if !regex.is_empty() && !accs[idx].swift_testing_filters.contains(&regex) {
                            accs[idx].swift_testing_filters.push(regex);
                        }
                    } else if b.uses_swift_testing && !b.uses_xctest {
                        push_st_or_fail(idx, &norm, false, bundles, &mut accs);
                    }
                } else {
                    let cls_meth = format!("{}/{}", segs[0], segs[1]);
                    for idx in 0..bundles.len() {
                        let b = &bundles[idx];
                        accs[idx].matched = true;
                        if b.uses_xctest && !accs[idx].xctest_specs.contains(&cls_meth) {
                            accs[idx].xctest_specs.push(cls_meth.clone());
                        }
                        if can_filter_st(b) {
                            let regex = xcloom_direct::format_swift_testing_filter_regex(&cls_meth);
                            if !regex.is_empty()
                                && !accs[idx].swift_testing_filters.contains(&regex)
                            {
                                accs[idx].swift_testing_filters.push(regex);
                            }
                        } else if b.uses_swift_testing && !b.uses_xctest {
                            push_st_or_fail(idx, &cls_meth, true, bundles, &mut accs);
                        }
                    }
                }
            }
            _ => {
                if let Some(idx) = find_bundle(&norm) {
                    let b = &bundles[idx];
                    accs[idx].matched = true;
                    let spec = segs[1..].join("/");
                    if b.uses_xctest && !accs[idx].xctest_specs.contains(&spec) {
                        accs[idx].xctest_specs.push(spec);
                    }
                    if can_filter_st(b) {
                        let st_id = b.rewrite_module_prefix(&norm, &segs);
                        let regex = xcloom_direct::format_swift_testing_filter_regex(&st_id);
                        if !regex.is_empty() && !accs[idx].swift_testing_filters.contains(&regex) {
                            accs[idx].swift_testing_filters.push(regex);
                        }
                    } else if b.uses_swift_testing && !b.uses_xctest {
                        push_st_or_fail(idx, &norm, false, bundles, &mut accs);
                    }
                }
            }
        }
    }

    accs.into_iter()
        .map(|acc| {
            if !acc.matched {
                DirectBundleFilterPlan::Skip
            } else if !acc.unsupported_reasons.is_empty() {
                DirectBundleFilterPlan::Unsupported {
                    reason: acc.unsupported_reasons.join("; "),
                }
            } else {
                let diagnostic = (!acc.diagnostics.is_empty()).then(|| acc.diagnostics.join("; "));
                if acc.run_all
                    || (acc.xctest_specs.is_empty() && acc.swift_testing_filters.is_empty())
                {
                    DirectBundleFilterPlan::RunAll { diagnostic }
                } else {
                    let xctest_spec =
                        (!acc.xctest_specs.is_empty()).then(|| acc.xctest_specs.join(","));
                    DirectBundleFilterPlan::Filtered {
                        xctest_spec,
                        swift_testing_filters: acc.swift_testing_filters,
                        diagnostic,
                    }
                }
            }
        })
        .collect()
}

/// Verify that every requested filter specifier targeting a Direct test bundle matches one of the
/// available bundle aliases (`stem`, `target_name`, or `module_name`). Exempts Swift Testing IDs
/// (`looks_like_swift_testing_id` or membership in `swift_testing_ids`, regardless of segment
/// count) and permissive 1-/2-segment `--filter` class/method patterns, while failing closed on
/// unmatched strict `--only-testing` targets and 3+-segment `Target/Class/method` specs.
pub(crate) fn validate_direct_bundle_filter_targets(
    bundles: &[DirectBundleMeta],
    filter_specs: &[xcloom_direct::DirectTestFilterSpec],
    swift_testing_ids: &BTreeSet<String>,
) -> Result<()> {
    if filter_specs.is_empty() {
        return Ok(());
    }
    let mut unmatched: Vec<String> = Vec::new();
    for spec in filter_specs {
        let raw_trimmed = spec.raw.trim();
        let norm = if bundles
            .iter()
            .any(|b| b.matches_exact_first_segment(raw_trimmed))
        {
            raw_trimmed.to_string()
        } else {
            normalize_test_identifier(raw_trimmed)
        };
        if norm.is_empty() {
            continue;
        }
        let segs: Vec<&str> = norm
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            continue;
        }
        if bundles.iter().any(|b| b.matches_filter_target(&norm)) {
            continue;
        }
        if looks_like_swift_testing_id(&norm) || swift_testing_ids.contains(&norm) {
            continue;
        }
        if !spec.strict_target_prefix && segs.len() < 3 {
            continue;
        }
        if let Some(label) = xcloom_direct::filter_unmatched_target_label(&norm)
            && !unmatched.iter().any(|u| u == label)
        {
            unmatched.push(label.to_string());
        }
    }
    if !unmatched.is_empty() {
        let available: Vec<&str> = bundles
            .iter()
            .map(|b| {
                if !b.target_name.is_empty() {
                    b.target_name.as_str()
                } else {
                    b.stem.as_str()
                }
            })
            .collect();
        bail!(
            "XCLOOM-DIRECT-TEST: requested --only-testing target(s) [{}] not found in direct test targets [{}]; pass valid target names or use `--engine auto` or `--engine xcodebuild`",
            unmatched.join(", "),
            available.join(", ")
        );
    }
    Ok(())
}
