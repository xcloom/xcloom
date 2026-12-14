//! Test filter splitting, `--affected`/`--only-failed` intersection, history-backed token
//! resolution, and runner filter formatting (`xcodebuild` and SwiftPM).

use crate::devux::TestArgs;
use std::collections::BTreeSet;
use std::path::Path;
use xcloom_direct::{looks_like_swift_testing_id, normalize_test_identifier};
use xcloom_worker::test_flakes::load_test_run_history;

pub(crate) fn split_user_filter_slice(raw_filters: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in raw_filters {
        for part in raw.split(',') {
            let norm = normalize_test_identifier(part);
            if !norm.is_empty() && !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

pub(super) fn has_user_filters(raw_filters: &[String]) -> bool {
    !split_user_filter_slice(raw_filters).is_empty()
}

pub(super) fn format_user_filter_display(raw_filters: &[String]) -> String {
    raw_filters
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn combined_user_filter_raws(args: &TestArgs) -> Vec<String> {
    let mut out = Vec::with_capacity(args.filter.len() + args.only_testing.len());
    out.extend(args.filter.iter().cloned());
    out.extend(args.only_testing.iter().cloned());
    out
}

/// Resolve the active filter list for a single test-runner invocation.
pub(crate) fn effective_runner_filters(args: &TestArgs) -> Vec<String> {
    if !args.extra_filters.is_empty() {
        return args
            .extra_filters
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(normalize_test_identifier)
            .collect();
    }
    split_user_filter_slice(&combined_user_filter_raws(args))
}

/// Resolve typed Direct Engine filter specs preserving whether each token came from strict
/// `--only-testing` (`strict_target_prefix = true`) or permissive `--filter` (`false`).
pub(crate) fn effective_direct_filter_specs(
    args: &TestArgs,
) -> Vec<xcloom_direct::DirectTestFilterSpec> {
    if !args.extra_filter_specs.is_empty() {
        return args.extra_filter_specs.clone();
    }
    if !args.extra_filters.is_empty() {
        return args
            .extra_filters
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| xcloom_direct::DirectTestFilterSpec::filter(normalize_test_identifier(s)))
            .collect();
    }
    let mut specs: Vec<xcloom_direct::DirectTestFilterSpec> = Vec::new();
    for norm in split_user_filter_slice(&args.filter) {
        if !specs.iter().any(|s| s.raw == norm) {
            specs.push(xcloom_direct::DirectTestFilterSpec::filter(norm));
        }
    }
    for norm in split_user_filter_slice(&args.only_testing) {
        if let Some(existing) = specs.iter_mut().find(|s| s.raw == norm) {
            existing.strict_target_prefix = true;
        } else {
            specs.push(xcloom_direct::DirectTestFilterSpec::only_testing(norm));
        }
    }
    specs
}

/// Intersect `--affected` target names with an explicit user `--filter` specification.
///
/// - Target-qualified filters (`Target`, `Target/Class`, `Target/Class/method`) are kept only when
///   `Target` is in `affected_targets`.
/// - Unqualified filters (`Class` or `Class/method` whose first segment is NOT a known test target)
///   are scoped onto each affected target (`<Target>/<Class>` or `<Target>/<Class>/<method>`).
#[cfg(test)]
pub(crate) fn intersect_affected_and_user_filters(
    affected_targets: &[String],
    all_test_targets: &[String],
    raw_filter: &str,
) -> Vec<String> {
    intersect_affected_and_user_filters_slice(
        affected_targets,
        all_test_targets,
        &[raw_filter.to_string()],
    )
}

pub(crate) fn intersect_affected_and_user_filters_slice(
    affected_targets: &[String],
    all_test_targets: &[String],
    raw_filters: &[String],
) -> Vec<String> {
    let user_tokens = split_user_filter_slice(raw_filters);
    if user_tokens.is_empty() {
        return affected_targets.to_vec();
    }
    if affected_targets.is_empty() {
        return Vec::new();
    }
    let affected_set: BTreeSet<&str> = affected_targets.iter().map(String::as_str).collect();
    let all_set: BTreeSet<&str> = all_test_targets.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    let mut push_unique = |item: String| {
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    };

    for tok in user_tokens {
        let segs: Vec<&str> = tok
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        match segs.len() {
            0 => {}
            1 => {
                let s0 = segs[0];
                if affected_set.contains(s0) {
                    push_unique(s0.to_string());
                } else if all_set.contains(s0) {
                    // Explicit unaffected target: excluded by intersection.
                } else {
                    for target in affected_targets {
                        push_unique(format!("{target}/{s0}"));
                    }
                }
            }
            2 => {
                let (s0, s1) = (segs[0], segs[1]);
                if affected_set.contains(s0) {
                    push_unique(format!("{s0}/{s1}"));
                } else if all_set.contains(s0) {
                    // Explicit unaffected target: excluded by intersection.
                } else {
                    for target in affected_targets {
                        push_unique(format!("{target}/{s0}/{s1}"));
                    }
                }
            }
            _ => {
                if affected_set.contains(segs[0]) {
                    push_unique(segs.join("/"));
                }
            }
        }
    }
    out
}

/// Intersect `--only-failed` history IDs with an explicit user `--filter` specification.
pub(crate) fn intersect_only_failed_and_user_filters_slice(
    failed_ids: &[String],
    raw_filters: &[String],
) -> Vec<String> {
    let user_tokens = split_user_filter_slice(raw_filters);
    if user_tokens.is_empty() {
        return failed_ids
            .iter()
            .map(|id| normalize_test_identifier(id))
            .collect();
    }
    let mut out = Vec::new();
    for raw_id in failed_ids {
        let id = normalize_test_identifier(raw_id);
        let matched = user_tokens
            .iter()
            .any(|uf| filter_token_matches_id(uf, &id));
        if matched && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// Whether test `id` is selected by filter `token`: the same test, a test inside the `token`
/// scope (`Target`, `Target/Class`), a test whose id ends in `token`, or one with `token` as a
/// segment.
fn filter_token_matches_id(token: &str, id: &str) -> bool {
    id == token
        || id.starts_with(&format!("{token}/"))
        || id.ends_with(&format!("/{token}"))
        || id.split('/').any(|seg| seg == token)
}

/// How a `--filter` token relates to the test ids recorded by earlier runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FilterTokenResolution {
    /// The token names a recorded test or scope, or nothing is recorded: pass it on unchanged.
    AsGiven,
    /// A bare method name, an id without its target, or a truncated leaf name that matches
    /// exactly one recorded test.
    Unique(String),
    /// A class or suite named without its target (`CartTests`, `Suite/Nested`): the recorded
    /// scopes (`AppTests/CartTests`) that end in the token, one per target that has it.
    Scopes(Vec<String>),
    /// Recorded tests the token could mean (empty when it matches none). Passed on unchanged.
    Candidates(Vec<String>),
}

fn strip_call_parens(s: &str) -> &str {
    s.strip_suffix("()").unwrap_or(s)
}

/// Match `token` against `recorded` test ids. A token equal to whole segments in the middle of
/// an id (a class or suite without its target) selects that scope. Otherwise an id is a
/// candidate when, starting at one of its segment boundaries, it equals the token or continues
/// the token inside its last segment (so a class name never collapses onto one of its tests).
pub(crate) fn resolve_filter_token(token: &str, recorded: &[String]) -> FilterTokenResolution {
    let t = strip_call_parens(token.trim());
    if t.is_empty() || recorded.is_empty() {
        return FilterTokenResolution::AsGiven;
    }
    let scope_prefix = format!("{t}/");
    let mut scopes: Vec<String> = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    for id in recorded {
        let k = strip_call_parens(id.trim());
        if k == t && id.trim() != token.trim() {
            // `Suite/test` for the recorded `Suite/test()`: run it by the recorded spelling,
            // since xcodebuild needs the `()` of a Swift Testing function.
            return FilterTokenResolution::Unique(id.clone());
        }
        if k == t || k.starts_with(&scope_prefix) {
            return FilterTokenResolution::AsGiven;
        }
        for (i, _) in k.match_indices('/') {
            if k[i + 1..].starts_with(&scope_prefix) {
                let scope = k[..i + 1 + t.len()].to_string();
                if !scopes.contains(&scope) {
                    scopes.push(scope);
                }
            }
        }
        let mut tails = std::iter::once(k).chain(k.match_indices('/').map(|(i, _)| &k[i + 1..]));
        let hit = tails.any(|tail| {
            tail.strip_prefix(t)
                .is_some_and(|rest| rest.is_empty() || !rest.contains('/'))
        });
        if hit && !candidates.contains(id) {
            candidates.push(id.clone());
        }
    }
    if !scopes.is_empty() {
        FilterTokenResolution::Scopes(scopes)
    } else if candidates.len() == 1 {
        FilterTokenResolution::Unique(candidates.remove(0))
    } else {
        FilterTokenResolution::Candidates(candidates)
    }
}

/// Test ids recorded for `repo_id` by earlier runs, most recently seen first, leaving out ids
/// the last full run did not see (tests deleted since).
pub(crate) fn recorded_test_ids(cache_base: &Path, repo_id: &str) -> Vec<String> {
    let Ok(Some(history)) = load_test_run_history(cache_base, repo_id) else {
        return Vec::new();
    };
    history.current_test_ids()
}

/// Replace each filter token that matches exactly one recorded test with that test's id, and a
/// class or suite named without its target with its recorded scopes. Returns the filters to run
/// and one note per replacement.
pub(crate) fn resolve_user_filters(
    tokens: &[String],
    recorded: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(tokens.len());
    let mut notes = Vec::new();
    for tok in tokens {
        let resolved = match resolve_filter_token(tok, recorded) {
            FilterTokenResolution::Unique(id) => {
                notes.push(format!(
                    "--filter `{tok}` matches one recorded test; running `{id}`"
                ));
                vec![id]
            }
            FilterTokenResolution::Scopes(scopes) => {
                notes.push(format!(
                    "--filter `{tok}` names a recorded class or suite; running {}",
                    list_some_ids(&scopes)
                ));
                scopes
            }
            _ => vec![tok.clone()],
        };
        for r in resolved {
            if !out.contains(&r) {
                out.push(r);
            }
        }
    }
    (out, notes)
}

const MAX_LISTED_TEST_IDS: usize = 8;

fn list_some_ids(ids: &[String]) -> String {
    let shown = ids
        .iter()
        .take(MAX_LISTED_TEST_IDS)
        .map(|id| format!("`{id}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if ids.len() > MAX_LISTED_TEST_IDS {
        format!("{shown} (and {} more)", ids.len() - MAX_LISTED_TEST_IDS)
    } else {
        shown
    }
}

/// Error text for a test selection that ran zero tests, naming the selection and listing
/// recorded test ids the user may have meant.
pub(crate) fn zero_tests_selected_message(
    selection: &str,
    tokens: &[String],
    recorded: &[String],
) -> String {
    let mut msg = format!("{selection} matched 0 tests");
    let mut ambiguous: Vec<String> = Vec::new();
    for tok in tokens {
        if let FilterTokenResolution::Candidates(c) = resolve_filter_token(tok, recorded) {
            for id in c {
                if !ambiguous.contains(&id) {
                    ambiguous.push(id);
                }
            }
        }
    }
    if ambiguous.len() > 1 {
        msg.push_str(&format!(
            "; it could mean several recorded tests, pass one of: {}",
            list_some_ids(&ambiguous)
        ));
    } else if recorded.is_empty() {
        msg.push_str(
            "; no test ids are recorded for this project yet (run `xcloom test` once without a filter to record them)",
        );
    } else {
        msg.push_str(&format!(
            "; recorded test ids include: {}",
            list_some_ids(recorded)
        ));
    }
    msg
}

/// Formatted `xcodebuild test` `-only-testing:` arguments plus any honest fallback diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XcodebuildFilterPlan {
    pub(crate) only_testing_args: Vec<String>,
    pub(crate) diagnostics: Vec<String>,
}

/// Format canonical filter IDs into valid `xcodebuild -only-testing:<Target>[/<Class>[/<method>]]`
/// arguments, handling Swift Testing `@Test` IDs cleanly without passing invalid bare names.
pub(crate) fn format_xcodebuild_filter_args(
    filters: &[String],
    swift_testing_ids: &BTreeSet<String>,
) -> XcodebuildFilterPlan {
    let mut only_testing_args: Vec<String> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let mut bare_swift_testing_fallback = false;

    for raw in filters {
        let norm = normalize_test_identifier(raw);
        if norm.is_empty() {
            continue;
        }
        // Whitespace alone does not identify a Swift Testing display name. Keep bare
        // target names intact for both flags unless the runner recorded a Swift test.
        let bare_target =
            norm.contains(char::is_whitespace) && !norm.contains(['/', '(', ')', '"']);
        if swift_testing_ids.contains(&norm) || (!bare_target && looks_like_swift_testing_id(&norm))
        {
            let parts: Vec<_> = norm
                .split('/')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some((leaf, prefix)) = parts.split_last()
                && !prefix.is_empty()
            {
                // A two-part display name may have a suite but no target prefix.
                let function = is_swift_function_name(leaf);
                let qualified = function || prefix.len() > 1;
                let scope_len = prefix
                    .iter()
                    .enumerate()
                    .take_while(|(i, p)| {
                        is_escaped_identifier(p)
                            || (!p.contains('"')
                                && ((*i == 0 && qualified) || !p.contains(char::is_whitespace)))
                    })
                    .count();
                let spec = if scope_len == prefix.len() && function {
                    // Swift Testing ids keep their parentheses for xcodebuild.
                    parts.join("/")
                } else if scope_len > 0 {
                    let scope = prefix[..scope_len].join("/");
                    diagnostics.push(format!(
                        "Swift Testing display name '{norm}' cannot be passed directly to xcodebuild -only-testing; narrowing to '{scope}'"
                    ));
                    scope
                } else {
                    bare_swift_testing_fallback = true;
                    diagnostics.push(format!(
                        "Swift Testing test '{norm}' has no target prefix for xcodebuild -only-testing; falling back to unfiltered scheme run"
                    ));
                    continue;
                };
                if !only_testing_args.contains(&spec) {
                    only_testing_args.push(spec);
                }
            } else {
                bare_swift_testing_fallback = true;
                diagnostics.push(format!(
                    "Bare Swift Testing test '{norm}' lacks a test target prefix for xcodebuild -only-testing; falling back to unfiltered scheme run"
                ));
            }
        } else if !only_testing_args.contains(&norm) {
            only_testing_args.push(norm);
        }
    }

    if bare_swift_testing_fallback {
        // An unqualified Swift Testing retry must not silently omit itself because other filters
        // were present; fall back cleanly to running the scheme with the explicit diagnostic.
        only_testing_args.clear();
    }

    XcodebuildFilterPlan {
        only_testing_args,
        diagnostics,
    }
}

fn is_escaped_identifier(name: &str) -> bool {
    name.strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .is_some_and(|s| !s.is_empty() && !s.contains(['`', '\n', '\r']))
}

/// Keep explicit signatures intact. Only Xcode can tell whether the spelling matches a
/// compiled test. Replacing a misspelled method with its suite can run unrelated tests.
fn is_swift_function_name(leaf: &str) -> bool {
    let is_ident = |s: &str| {
        is_escaped_identifier(s)
            || (!s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
    };
    // An escaped name can itself contain parentheses before its argument list.
    let Some((name, labels)) = leaf.strip_suffix(')').and_then(|s| s.rsplit_once('(')) else {
        return is_ident(leaf);
    };
    !name.is_empty()
        && (labels.is_empty()
            || labels
                .strip_suffix(':')
                .is_some_and(|l| l.split(':').all(is_ident)))
}

/// SwiftPM searches for substrings. A renamed method must not pass a retry by matching
/// a sibling with a longer name. A suite still selects its children.
pub(crate) fn format_swiftpm_filter_arg(filters: &[String]) -> Option<String> {
    (!filters.is_empty()).then(|| {
        filters
            .iter()
            .map(|id| xcloom_direct::format_swift_testing_filter_regex(id))
            .collect::<Vec<_>>()
            .join("|")
    })
}
