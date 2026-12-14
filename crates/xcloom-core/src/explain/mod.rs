use crate::config::{
    guard_no_real_host_user_path_in_tests, home_dir, is_ignored_workspace_dir_opts,
};
use crate::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use crate::disk::{remove_dir_tree_no_follow, verify_confined_no_symlink};
use anyhow::{bail, Context, Result};
use rand::TryRng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

mod catalog;
mod catalog_cli_codes;
mod catalog_remote_codes;
mod catalog_xcloom;
mod line_rules;
mod needle_index;

use line_rules::LineRule;

/// Diagnostic severity for explained root causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplainSeverity {
    Error,
    Warning,
    Info,
}

impl ExplainSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warning => "WARN",
            Self::Info => "INFO",
        }
    }
}

/// Strictly enumerated, non-destructive, root-confined safe auto-fixes supported by `xcloom explain --apply`.
///
/// Arbitrary shell strings from untrusted error text are NEVER represented or executed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SafeAutoFix {
    /// Remove stale Clang/Swift `ModuleCache.noindex` directories strictly confined to verified roots.
    ClearStaleModuleCache { target_dirs: Vec<PathBuf> },
    /// Inspect (and optionally patch with backup) `ENABLE_USER_SCRIPT_SANDBOXING = YES` entries
    /// inside repo-confined `.pbxproj` / `.xcconfig` files. Defaults to `dry_run_only: true`.
    DisableUserScriptSandboxingCheck {
        candidate_files: Vec<PathBuf>,
        dry_run_only: bool,
    },
    /// Remove stale repo-local `DerivedData` directories strictly confined inside `repo_root`.
    RunXcloomCleanDerivedData { target_dirs: Vec<PathBuf> },
    /// Non-mutating check of CocoaPods manifest/Podfile state inside `repo_root`.
    RunPodInstallGuidance {
        #[serde(skip_serializing_if = "Option::is_none")]
        podfile_path: Option<PathBuf>,
    },
    /// Non-mutating syntax verification of `Package.resolved` inside `repo_root`.
    VerifySwiftPmResolution {
        #[serde(skip_serializing_if = "Option::is_none")]
        package_resolved_path: Option<PathBuf>,
    },
}

impl SafeAutoFix {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::ClearStaleModuleCache { .. } => "clear_stale_module_cache",
            Self::DisableUserScriptSandboxingCheck { .. } => "disable_user_script_sandboxing_check",
            Self::RunXcloomCleanDerivedData { .. } => "run_xcloom_clean_derived_data",
            Self::RunPodInstallGuidance { .. } => "run_pod_install_guidance",
            Self::VerifySwiftPmResolution { .. } => "verify_swiftpm_resolution",
        }
    }
}

/// Structured explanation for a single matched Apple/Xcode/iOS/XCLoom failure root cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainedDiagnosis {
    pub id: String,
    pub severity: ExplainSeverity,
    pub priority: u32,
    pub title: String,
    pub root_cause: String,
    pub matched_excerpt: String,
    pub suggested_commands: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_fix: Option<SafeAutoFix>,
}

/// Full report returned by [`explain_error_text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainReport {
    pub matched: bool,
    pub diagnoses: Vec<ExplainedDiagnosis>,
    pub raw_error_count: usize,
    /// What the catalog covers, set when nothing matched so JSON readers get the same
    /// explanation as the text output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Result returned by [`apply_safe_fix`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyFixReport {
    pub fix_kind: String,
    pub applied: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_paths: Vec<PathBuf>,
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    h.contains(&n)
}

fn trim_excerpt(line: &str) -> String {
    let collapsed = line.trim();
    const MAX_LEN: usize = 220;
    if collapsed.chars().count() <= MAX_LEN {
        collapsed.to_string()
    } else {
        let mut s: String = collapsed.chars().take(MAX_LEN - 3).collect();
        s.push_str("...");
        s
    }
}

/// `xcloom provision --profile-type` for the signing kind a lower-cased error line names, so
/// distribution and Ad Hoc errors get a distribution profile (and certificate), not a
/// development one. Catalog commands write it as `<PROFILE_TYPE>`.
fn profile_type_for_line(line_lower: &str) -> &'static str {
    let has = |n: &str| line_lower.contains(n);
    if has("developer id") {
        "mac-app-direct"
    } else if has("mac app store") || has("mac app distribution") || has("mac installer") {
        "mac-app-store"
    } else if has("mac development") || has("mac app development") {
        "mac-app-development"
    } else if has("ad hoc") || has("ad-hoc") || has("adhoc") {
        "ios-app-adhoc"
    } else if has("distribution") || has("app store") {
        "ios-app-store"
    } else {
        "ios-app-development"
    }
}

/// A local SwiftPM package path (`.package(path:)` or a local Xcode package reference) that does
/// not exist: returns the path SwiftPM reported.
fn missing_local_package_path(line: &str) -> Option<&str> {
    if !(contains_ci(line, "doesn't exist in file system") || contains_ci(line, "does not exist")) {
        return None;
    }
    let rest = line.split_once("package at '")?.1;
    let (path, tail) = rest.split_once('\'')?;
    contains_ci(tail, "cannot be accessed").then_some(path)
}

fn find_repo_module_cache_dirs(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for rel in [
        "DerivedData/ModuleCache.noindex",
        "build/DerivedData/ModuleCache.noindex",
        ".xcloom/DerivedData/ModuleCache.noindex",
        ".build/ModuleCache.noindex",
        "ModuleCache.noindex",
    ] {
        let cand = repo_root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&cand)
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            out.push(cand);
        }
    }
    out
}

fn find_repo_derived_data_dirs(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for rel in ["DerivedData", "build/DerivedData", ".xcloom/DerivedData"] {
        let cand = repo_root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&cand)
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            out.push(cand);
        }
    }
    out
}

fn line_has_user_script_sandboxing_yes(line: &str) -> bool {
    line.contains("ENABLE_USER_SCRIPT_SANDBOXING = YES")
        || line.contains("ENABLE_USER_SCRIPT_SANDBOXING = \"YES\"")
}

fn disable_user_script_sandboxing_in_text(text: &str) -> String {
    text.replace(
        "ENABLE_USER_SCRIPT_SANDBOXING = \"YES\"",
        "ENABLE_USER_SCRIPT_SANDBOXING = \"NO\"",
    )
    .replace(
        "ENABLE_USER_SCRIPT_SANDBOXING = YES",
        "ENABLE_USER_SCRIPT_SANDBOXING = NO",
    )
}

fn find_sandboxing_candidate_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(repo_root.to_path_buf(), 0)];
    const MAX_DEPTH: usize = 4;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if meta.file_type().is_dir() {
                if depth >= MAX_DEPTH {
                    continue;
                }
                if name.ends_with(".xcodeproj") {
                    let pbx = p.join("project.pbxproj");
                    if let Ok(pm) = fs::symlink_metadata(&pbx)
                        && pm.file_type().is_file()
                        && let Ok(txt) = fs::read_to_string(&pbx)
                        && line_has_user_script_sandboxing_yes(&txt)
                    {
                        candidates.push(pbx);
                    }
                    continue;
                }
                if is_ignored_workspace_dir_opts(&name, true) {
                    continue;
                }
                stack.push((p, depth + 1));
            } else if meta.file_type().is_file()
                && name.ends_with(".xcconfig")
                && let Ok(txt) = fs::read_to_string(&p)
                && line_has_user_script_sandboxing_yes(&txt)
            {
                candidates.push(p);
            }
        }
    }
    candidates.sort();
    candidates
}

fn find_repo_file_candidates(repo_root: &Path, filename: &str) -> Option<PathBuf> {
    let direct = repo_root.join(filename);
    if let Ok(m) = fs::symlink_metadata(&direct)
        && m.file_type().is_file()
    {
        return Some(direct);
    }
    let Ok(rd) = fs::read_dir(repo_root) else {
        return None;
    };
    let mut subdirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    subdirs.sort();
    for sub in subdirs {
        let Ok(m) = fs::symlink_metadata(&sub) else {
            continue;
        };
        if !m.file_type().is_dir() || m.file_type().is_symlink() {
            continue;
        }
        let name = sub
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if is_ignored_workspace_dir_opts(&name, true) {
            continue;
        }
        let nested = sub.join(filename);
        if let Ok(nm) = fs::symlink_metadata(&nested)
            && nm.file_type().is_file()
        {
            return Some(nested);
        }
    }
    None
}

fn extract_engine_fallback_reason(lines: &[&str]) -> Option<(String, Option<String>)> {
    for &line in lines {
        let low = line.to_ascii_lowercase();
        if let Some(pos) = low.find("engine_fallback_reason") {
            let after = &line[pos + "engine_fallback_reason".len()..];
            let trimmed = after.trim_start_matches(|c: char| {
                c.is_whitespace() || c == '"' || c == '\'' || c == ':' || c == '='
            });
            let val_low = trimmed.to_ascii_lowercase();
            if val_low.is_empty()
                || val_low.starts_with("null")
                || val_low.starts_with("none")
                || val_low.starts_with("\"\"")
            {
                continue;
            }
            let reason_clean = trimmed
                .trim_end_matches([',', '}', ']', '"', '\'', ' '])
                .trim()
                .to_string();
            if !reason_clean.is_empty() {
                return Some((trim_excerpt(line), Some(reason_clean)));
            }
        }
        if low.contains("falling back to xcodebuild")
            || low.contains("fallback to xcodebuild")
            || low.contains("direct engine unsupported")
            || low.contains("direct-build fallback")
        {
            return Some((trim_excerpt(line), None));
        }
    }
    None
}

fn extract_xcloom_252_code(line: &str) -> Option<String> {
    let upper = line.to_ascii_uppercase();
    let idx = upper.find("XCLOOM-252-")?;
    let tail = &upper[idx..];
    let code: String = tail
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if code.len() > "XCLOOM-252-".len() {
        Some(code)
    } else {
        None
    }
}

/// Number of distinct errors the text lists. Itemized errors are compiler diagnostics with a
/// file location and XCLoom `[ERROR] ...` lines (preflight findings, build summaries); when there
/// are any, trailing summaries such as `error: swiftc (App) failed (exit 1)` are not counted
/// again. Text with no itemized error falls back to every `error:` line the parser found.
fn count_itemized_errors(lines: &[&str], diags: &[CompilerDiagnostic]) -> usize {
    let errors: Vec<&CompilerDiagnostic> = diags.iter().filter(|d| d.severity == "error").collect();
    let located: Vec<&str> = errors
        .iter()
        .filter(|d| d.file.is_some())
        .map(|d| d.message.as_str())
        .collect();
    let mut bracketed: HashSet<&str> = HashSet::new();
    for line in lines {
        if let Some(rest) = line.trim().strip_prefix("[ERROR]") {
            let rest = rest.trim();
            // `[ERROR] file:12:3: message` repeats a located diagnostic already counted.
            if !rest.is_empty() && !located.iter().any(|m| rest.ends_with(m)) {
                bracketed.insert(rest);
            }
        }
    }
    match (located.len() + bracketed.len(), errors.len()) {
        (0, 0) => lines.iter().filter(|l| is_error_line(l)).count(),
        (0, n) | (n, _) => n,
    }
}

/// A line that reports an error without a parseable location: `error: ...`, `tool: error: ...`,
/// or XCLoom's own `xcloom: error [code]: ...`.
fn is_error_line(line: &str) -> bool {
    let l = line.trim_start().to_ascii_lowercase();
    l.starts_with("error:") || l.contains(": error:") || l.contains(": error [")
}

/// The ITMS entitlements code a line reports and its cause, as XCLoom preflight and App Store
/// Connect use them. Lines without a code are classified by the entitlement they name.
fn entitlements_code_and_cause(line: &str) -> (&'static str, &'static str) {
    if contains_ci(line, "ITMS-90047")
        || (!contains_ci(line, "ITMS-9004") && contains_ci(line, "beta-reports-active"))
    {
        (
            "ITMS-90047",
            "The App Store / TestFlight signature lacks `beta-reports-active = true`. Distribution provisioning profiles grant it; development or ad-hoc signing, or a simulator build, does not.",
        )
    } else if contains_ci(line, "ITMS-90045") {
        (
            "ITMS-90045",
            "The code signature has no ASN.1 DER entitlements blob (`0xfade7172`), which current iOS and App Store Connect require. Simulator and ad-hoc signatures often lack it; re-sign with a current codesign or XCLoom signer and a distribution profile.",
        )
    } else {
        (
            "ITMS-90046",
            "App Store Connect rejected the build's code-signing entitlements: typically debug `get-task-allow` is set on a release archive, `application-identifier` is missing because the app was not signed with a provisioning profile, or an entitlement is not allowed by the profile.",
        )
    }
}

/// The ITMS binary-slice code a line reports, its cause and the commands that check it.
/// `ITMS-90208` covers several Mach-O and Info.plist problems; the line says which one.
fn binary_slice_code_and_cause(
    line: &str,
) -> (&'static str, &'static str, &'static [&'static str]) {
    const PREFLIGHT: &str = "xcloom preflight <path/to/App.ipa> --method app-store";
    if contains_ci(line, "ITMS-90111") || contains_ci(line, "Invalid Toolchain") {
        (
            "ITMS-90111",
            "App Store Connect rejects submissions compiled with a beta Xcode seed (ITMS-90111); rebuild using a GM/release Xcode version.",
            &[PREFLIGHT, "xcodebuild -version"],
        )
    } else if contains_ci(line, "ITMS-90208") && contains_ci(line, "simulator") {
        (
            "ITMS-90208",
            "The executable was built for the iOS Simulator: its LC_BUILD_VERSION platform is a simulator platform. App Store Connect and devices accept only device (iphoneos) builds; a Debug simulator .app cannot be uploaded.",
            &[
                "xcloom archive --platform ios",
                "xcrun vtool -show-build <path/to/App.app>/<Executable>",
                "xcloom preflight <path/to/App.app> --method app-store --simulator-precheck",
            ],
        )
    } else if contains_ci(line, "ITMS-90208") && contains_ci(line, "LC_BUILD_VERSION") {
        (
            "ITMS-90208",
            "An executable's LC_BUILD_VERSION load command is missing, has a zero SDK or minimum OS version, or names a platform that does not match the bundle (ITMS-90208). Rebuild it with the current Xcode for the app's platform.",
            &[PREFLIGHT, "xcrun vtool -show-build <path/to/App.app>/<Executable>"],
        )
    } else if contains_ci(line, "ITMS-90208") || contains_ci(line, "MinimumOSVersion") {
        (
            "ITMS-90208",
            "An embedded bundle or binary declares a MinimumOSVersion incompatible with its target SDK or parent app (ITMS-90208).",
            &[
                PREFLIGHT,
                "plutil -extract MinimumOSVersion raw <path/to/App.app>/Info.plist",
            ],
        )
    } else {
        (
            "ITMS-90087",
            "An embedded framework or binary still contains simulator architecture slices (x86_64/i386/iphonesimulator) forbidden in App Store uploads (ITMS-90087).",
            &[PREFLIGHT, "lipo -info <path/to/Embedded.framework/Embedded>"],
        )
    }
}

/// The catalog id `text` names when it is only an XCLoom or XCLoom Cloud error code such as
/// `build_failed` or `mcp_auth_required` (any case, surrounding whitespace or quotes ignored).
fn bare_cli_code(text: &str) -> Option<&'static str> {
    let word = text
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`');
    let is_code = !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !is_code {
        return None;
    }
    catalog_cli_codes::CLI_CODE_CATALOG
        .iter()
        .chain(catalog_remote_codes::REMOTE_CODE_CATALOG)
        .find(|r| r.id.eq_ignore_ascii_case(word))
        .map(|r| r.id)
}

/// One real error line per single-line catalog entry, for documentation and contract tests.
pub fn catalog_example_lines() -> Vec<&'static str> {
    catalog::all_rules().map(|r| r.example).collect()
}

struct DiagnosisSpec<'a> {
    dedup_family: &'static str,
    id: String,
    severity: ExplainSeverity,
    priority: u32,
    title: &'a str,
    root_cause: String,
    excerpt: &'a str,
    suggested_commands: Vec<String>,
    auto_fix: Option<SafeAutoFix>,
}

struct DiagnosisCollector {
    diagnoses: Vec<ExplainedDiagnosis>,
    seen_ids: HashSet<&'static str>,
}

impl DiagnosisCollector {
    fn new() -> Self {
        Self {
            diagnoses: Vec::new(),
            seen_ids: HashSet::new(),
        }
    }

    fn push(&mut self, spec: DiagnosisSpec<'_>) {
        if self.seen_ids.insert(spec.dedup_family) {
            self.diagnoses.push(ExplainedDiagnosis {
                id: spec.id,
                severity: spec.severity,
                priority: spec.priority,
                title: spec.title.to_string(),
                root_cause: spec.root_cause,
                matched_excerpt: trim_excerpt(spec.excerpt),
                suggested_commands: spec.suggested_commands,
                auto_fix: spec.auto_fix,
            });
        }
    }
}

struct LineMatchIndex<'a> {
    lines: &'a [&'a str],
    hand_written: Vec<Vec<usize>>,
}

impl<'a> LineMatchIndex<'a> {
    fn matched_lines(&self, rule: LineRule) -> impl Iterator<Item = &'a str> + '_ {
        self.hand_written[rule.index()]
            .iter()
            .map(|&i| self.lines[i])
    }

    fn first_line(&self, rule: LineRule) -> Option<&'a str> {
        self.matched_lines(rule).next()
    }
}

/// Analyze raw stderr/stdout from `xcodebuild`, `swiftc`, `clang`, `codesign`, `devicectl`,
/// `simctl`, `altool`/`iTMSTransporter`, or `xcloom` and return prioritized root-cause diagnoses.
///
/// A bare XCLoom error code (`build_failed`, `project_not_found`), as `--json` prints in
/// `error.code`, is looked up as the code itself.
pub fn explain_error_text(raw_output: &str, repo_root: Option<&Path>) -> ExplainReport {
    if let Some(id) = bare_cli_code(raw_output) {
        return explain_error_text(&format!("xcloom: error [{id}]"), repo_root);
    }
    let lines: Vec<&str> = raw_output.lines().collect();
    let lower_lines: Vec<String> = lines.iter().map(|l| l.to_ascii_lowercase()).collect();
    let mut hand_written = needle_index::explain_rules().matching_lines(&lower_lines);
    let catalog_matches = hand_written.split_off(LineRule::ALL.len());
    let matches = LineMatchIndex {
        lines: &lines,
        hand_written,
    };
    let raw_diags = parse_xcode_diagnostics(raw_output, repo_root, 64);
    let raw_error_count = count_itemized_errors(&lines, &raw_diags);

    let mut collector = DiagnosisCollector::new();
    collect_signing_and_appstore_diagnoses(&matches, &mut collector);
    collect_build_and_toolchain_diagnoses(&matches, repo_root, &mut collector);
    collect_catalog_diagnoses(&lines, &lower_lines, &catalog_matches, &mut collector);

    let mut diagnoses = collector.diagnoses;
    // Deterministic ordering: Error before Warning before Info, then higher priority first.
    diagnoses.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.id.cmp(&b.id))
    });

    // Generic codes (`build_failed`, `runtime_error`, ...) only say a command failed. Keep them
    // only for a lone line that nothing more specific explains: with more lines (the compiler or
    // tool output under XCLoom's line) or a located compiler diagnostic, the cause is elsewhere.
    let is_generic =
        |d: &ExplainedDiagnosis| catalog_cli_codes::GENERIC_CODE_IDS.contains(&d.id.as_str());
    let non_empty_lines = lines.iter().filter(|l| !l.trim().is_empty()).count();
    if non_empty_lines > 1 || !raw_diags.is_empty() || diagnoses.iter().any(|d| !is_generic(d)) {
        diagnoses.retain(|d| !is_generic(d));
    }
    let matched = !diagnoses.is_empty();
    ExplainReport {
        matched,
        diagnoses,
        raw_error_count,
        note: (!matched).then(|| catalog::COVERAGE_NOTE.to_string()),
    }
}

fn collect_signing_and_appstore_diagnoses(
    matches: &LineMatchIndex<'_>,
    out: &mut DiagnosisCollector,
) {
    // 1. 0xe800003a / AppExtensionBundleIdentifierPrefix
    if let Some(line) = matches.first_line(LineRule::ExtensionBundleIdPrefix) {
        out.push(DiagnosisSpec {
            dedup_family: "0xe800003a",
            id: "0xe800003a".into(),
            severity: ExplainSeverity::Error,
            priority: 96,
            title: "Embedded Extension or Watch App Bundle ID Prefix Mismatch",
            root_cause: "A nested .appex extension or Watch/*.app bundle has a CFBundleIdentifier that does not begin with the main app's CFBundleIdentifier followed by '.'.".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcloom preflight <path/to/App.app>".into(),
                "plutil -extract CFBundleIdentifier raw <path/to/App.app>/Info.plist".into(),
            ],
            auto_fix: None,
        });
    }

    // 2. 0xe800801c / DeviceNotRegistered (higher specificity than 0xe8008015)
    if let Some(line) = matches.first_line(LineRule::DeviceNotRegistered) {
        out.push(DiagnosisSpec {
            dedup_family: "0xe800801c",
            id: "0xe800801c".into(),
            severity: ExplainSeverity::Error,
            priority: 95,
            title: "Physical Device UDID Missing from Provisioning Profile",
            root_cause: "The target physical device is not registered on the Apple Developer team or is absent from the embedded provisioning profile's ProvisionedDevices list.".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcrun devicectl list devices".into(),
                "xcloom provision --bundle-id <BUNDLE_ID> --profile-type ios-app-development --device <UDID>:<NAME>".into(),
            ],
            auto_fix: None,
        });
    }

    // 3. 0xe8008015 / 0xe8008016 (Provisioning profile / entitlements mismatch on device install)
    if let Some(line) = matches.first_line(LineRule::ProfileOrEntitlementsMismatch) {
        let code = if contains_ci(line, "0xe8008016")
            || contains_ci(line, "invalid entitlements")
            || contains_ci(line, "entitlements")
        {
            "0xe8008016"
        } else {
            "0xe8008015"
        };
        out.push(DiagnosisSpec {
            dedup_family: "0xe8008015_16",
            id: code.into(),
            severity: ExplainSeverity::Error,
            priority: 92,
            title: "Provisioning Profile Missing or Entitlements Mismatch",
            root_cause: "Device installd rejected the app because the provisioning profile is missing/expired for this bundle ID, or the binary's signed entitlements exceed what the profile authorizes.".into(),
            excerpt: line,
            suggested_commands: vec![
                "codesign -d --entitlements :- <path/to/App.app>".into(),
                "xcloom preflight <path/to/App.app>".into(),
            ],
            auto_fix: None,
        });
    }

    // 4. ITMS-90045 / ITMS-90046 / ITMS-90047 (App Store / TestFlight entitlements). Each code
    // is its own diagnosis: preflight output lists them on separate lines with separate causes.
    for line in matches.matched_lines(LineRule::AppStoreEntitlements) {
        let (code, root_cause) = entitlements_code_and_cause(line);
        out.push(DiagnosisSpec {
            dedup_family: code,
            id: code.into(),
            severity: ExplainSeverity::Error,
            priority: 94,
            title: "Invalid App Store / TestFlight Signing Entitlements",
            root_cause: root_cause.into(),
            excerpt: line,
            suggested_commands: vec![
                "xcloom preflight <path/to/App.ipa> --method app-store".into(),
                "codesign -d --entitlements :- <path/to/App.app>".into(),
            ],
            auto_fix: None,
        });
    }

    // 5. ITMS-90087 / ITMS-90208 / ITMS-90111 (simulator slice / build version / beta Xcode),
    // one diagnosis per code, with the cause read from the matched line.
    for line in matches.matched_lines(LineRule::AppStoreBinarySlice) {
        let (code, detail, commands) = binary_slice_code_and_cause(line);
        out.push(DiagnosisSpec {
            dedup_family: code,
            id: code.into(),
            severity: ExplainSeverity::Error,
            priority: 94,
            title: "App Store Binary Architecture, Build Version, or Beta Toolchain Error",
            root_cause: detail.into(),
            excerpt: line,
            suggested_commands: commands.iter().map(|c| c.to_string()).collect(),
            auto_fix: None,
        });
    }

    // 6. ITMS-91053 / ITMS-91056 (PrivacyInfo.xcprivacy Required Reason API)
    if let Some(line) = matches.first_line(LineRule::PrivacyManifest) {
        let code = if contains_ci(line, "ITMS-91056") {
            "ITMS-91056"
        } else {
            "ITMS-91053"
        };
        out.push(DiagnosisSpec {
            dedup_family: "ITMS-91053_56",
            id: code.into(),
            severity: ExplainSeverity::Error,
            priority: 94,
            title: "Missing or Invalid PrivacyInfo.xcprivacy Required Reason API Declaration",
            root_cause: "The app or an embedded SDK references an Apple Required Reason API (file timestamps, UserDefaults, boot time, or disk space) without a valid PrivacyInfo.xcprivacy declaration (ITMS-91053/ITMS-91056).".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcloom preflight <path/to/App.ipa> --method app-store".into(),
                "xcloom xray <path/to/App.app>".into(),
            ],
            auto_fix: None,
        });
    }

    // 7. XCLOOM-252-* (Guideline 2.5.2 dev hot-reload/tunnel/sancov residue)
    if let Some(line) = matches.first_line(LineRule::Guideline252) {
        let code_tag = extract_xcloom_252_code(line).unwrap_or_else(|| "XCLOOM-252".into());
        out.push(DiagnosisSpec {
            dedup_family: "XCLOOM-252",
            id: code_tag.clone(),
            severity: ExplainSeverity::Error,
            priority: 97,
            title: "Guideline 2.5.2 Dev Hot-Reload / Coverage Residue Blocked",
            root_cause: format!(
                "App Store preflight ({code_tag}) blocked development hot-reload dylibs, tunnel metadata, or __xcloom_scov coverage instrumentation from shipping to App Store Connect."
            ),
            excerpt: line,
            suggested_commands: vec![
                "xcloom archive --configuration Release".into(),
                "xcloom preflight <path/to/App.ipa> --method app-store".into(),
            ],
            auto_fix: None,
        });
    }

    // 8. XCLOOM-SIGN-KEYCHAIN-UNIMPORTED: XCLoom checked its store and the Keychain, so the cause
    //    is known; repeat the import command the message names, and a simulator build only when
    //    the message offers one (the command accepts it).
    if let Some(line) = matches
        .matched_lines(LineRule::KeychainUnimported)
        .find(|l| !contains_ci(l, "errSec"))
    {
        let import = line
            .split('`')
            .find(|s| s.starts_with("xcloom sign import-keychain "))
            .unwrap_or("xcloom sign import-keychain --team-id <TEAM_ID>")
            .to_string();
        let mut commands = vec![import, "xcloom sign list-keychain".to_string()];
        if line.contains("`--platform ios-simulator`") {
            commands.push("xcloom build --platform ios-simulator".to_string());
        }
        let (title, cause) = if contains_ci(line, "cannot sign this build") {
            (
                "Distribution Identity Missing",
                "XCLoom's signing store has no credentials for this team, and the macOS Keychain holds only a development identity for it, which cannot sign a distribution build. Create the distribution certificate the message names, then import it from an interactive terminal.",
            )
        } else {
            (
                "Signing Identity Not Imported",
                "XCLoom's signing store has no credentials for this team, and the macOS Keychain identity the message names has not been imported. Import it once from an interactive terminal; XCLoom does not read Keychain private keys in a non-interactive run.",
            )
        };
        out.push(DiagnosisSpec {
            dedup_family: "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED",
            id: "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED".into(),
            severity: ExplainSeverity::Error,
            priority: 93,
            title,
            root_cause: format!("{cause} `xcloom sign list-keychain` shows which platforms each Keychain identity can sign for."),
            excerpt: line,
            suggested_commands: commands,
            auto_fix: None,
        });
    } else if let Some(line) = matches.first_line(LineRule::KeychainLockedOrUnimported) {
        out.push(DiagnosisSpec {
            dedup_family: "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED",
            id: "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED".into(),
            severity: ExplainSeverity::Error,
            priority: 93,
            title: "Keychain Locked or Signing Identity Not Imported",
            root_cause: "Code signing failed in a non-interactive/background build because the macOS Keychain is locked, denies partition ACL access (errSecInternalComponent), or has not been imported into XCLoom's keychain-free store. Local simulator builds do not require code signing.".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcloom build --local --platform ios-simulator".into(),
                "xcloom sign import-keychain --team-id <TEAM_ID>".into(),
                "security unlock-keychain ~/Library/Keychains/login.keychain-db".into(),
            ],
            auto_fix: None,
        });
    }

    // 17. CodeSignIdentityAmbiguous
    if let Some(line) = matches.first_line(LineRule::CodeSignIdentityAmbiguous) {
        out.push(DiagnosisSpec {
            dedup_family: "CodeSignIdentityAmbiguous",
            id: "CodeSignIdentityAmbiguous".into(),
            severity: ExplainSeverity::Error,
            priority: 92,
            title: "Ambiguous Code Signing Identity in Keychain",
            root_cause: "Multiple certificates with the same common name exist in Keychain (often an expired and a renewed cert), preventing codesign from selecting one by name.".into(),
            excerpt: line,
            suggested_commands: vec![
                "security find-identity -v -p codesigning".into(),
                "xcloom sign import-keychain --team-id <TEAM_ID>".into(),
            ],
            auto_fix: None,
        });
    }
}

fn collect_build_and_toolchain_diagnoses(
    matches: &LineMatchIndex<'_>,
    repo_root: Option<&Path>,
    out: &mut DiagnosisCollector,
) {
    // 9. SwiftVersionIncompatible / module stability mismatch
    if let Some(line) = matches.first_line(LineRule::SwiftVersionIncompatible) {
        let fix = repo_root
            .map(find_repo_derived_data_dirs)
            .filter(|v| !v.is_empty())
            .map(|target_dirs| SafeAutoFix::RunXcloomCleanDerivedData { target_dirs });
        out.push(DiagnosisSpec {
            dedup_family: "SwiftVersionIncompatible",
            id: "SwiftVersionIncompatible".into(),
            severity: ExplainSeverity::Error,
            priority: 91,
            title: "Swift Compiler Version / Module Stability Mismatch",
            root_cause: "A cached .swiftmodule or prebuilt .xcframework was compiled with a different Swift compiler without library evolution (BUILD_LIBRARY_FOR_DISTRIBUTION=YES).".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcodebuild -version".into(),
                "xcloom disk prune --safe --category derived_data".into(),
                "xcloom doctor".into(),
            ],
            auto_fix: fix,
        });
    }

    // 10. ClangModuleCacheCorrupt / malformed AST / PCH branch mismatch
    if let Some(line) = matches.first_line(LineRule::ClangModuleCacheCorrupt) {
        let target_dirs = repo_root
            .map(find_repo_module_cache_dirs)
            .unwrap_or_default();
        out.push(DiagnosisSpec {
            dedup_family: "ClangModuleCacheCorrupt",
            id: "ClangModuleCacheCorrupt".into(),
            severity: ExplainSeverity::Error,
            priority: 92,
            title: "Corrupt or Stale Clang Module Cache / Precompiled Header",
            root_cause: "Clang's ModuleCache.noindex or a precompiled header (.pch/.pcm) is corrupted or out of sync after an Xcode update, branch switch, or aborted build.".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcloom explain --apply".into(),
                "xcloom disk prune --safe --category derived_data".into(),
            ],
            auto_fix: Some(SafeAutoFix::ClearStaleModuleCache { target_dirs }),
        });
    }

    // 11. MultipleCommandsProduce
    if let Some(line) = matches.first_line(LineRule::MultipleCommandsProduce) {
        out.push(DiagnosisSpec {
            dedup_family: "MultipleCommandsProduce",
            id: "MultipleCommandsProduce".into(),
            severity: ExplainSeverity::Error,
            priority: 90,
            title: "Duplicate Build Output Path (Multiple Commands Produce)",
            root_cause: "Two build phases or targets write to the same output file inside the bundle (commonly Info.plist or a duplicate resource listed in Copy Bundle Resources).".into(),
            excerpt: line,
            suggested_commands: vec![
                "Inspect the target's Copy Bundle Resources phase and remove duplicate entries (especially Info.plist)".into(),
                "xcloom merge verify <path/to/App.xcodeproj>/project.pbxproj".into(),
            ],
            auto_fix: None,
        });
    }

    // 12. SandboxBashScriptDenied (ENABLE_USER_SCRIPT_SANDBOXING)
    // Require an actual Seatbelt sandbox denial signature (`Sandbox:` + `deny(`) so ordinary
    // xcodebuild PhaseScriptExecution env dumps (`export ENABLE_USER_SCRIPT_SANDBOXING=YES`) never
    // trigger false-positive diagnoses or `.pbxproj` mutations.
    if let Some(line) = matches.first_line(LineRule::SandboxDenied) {
        let candidate_files = repo_root
            .map(find_sandboxing_candidate_files)
            .unwrap_or_default();
        out.push(DiagnosisSpec {
            dedup_family: "SandboxBashScriptDenied",
            id: "SandboxBashScriptDenied".into(),
            severity: ExplainSeverity::Error,
            priority: 91,
            title: "User Script Sandboxing Blocked Build Phase Script",
            root_cause: "Xcode's ENABLE_USER_SCRIPT_SANDBOXING = YES denied a Run Script phase (such as rsync, CocoaPods, or codegen) access to undeclared input/output files.".into(),
            excerpt: line,
            suggested_commands: vec![
                "Add missing files to the Run Script phase Input/Output File Lists, or set ENABLE_USER_SCRIPT_SANDBOXING = NO".into(),
                "xcloom explain --apply".into(),
            ],
            auto_fix: Some(SafeAutoFix::DisableUserScriptSandboxingCheck {
                candidate_files,
                dry_run_only: true,
            }),
        });
    }

    // 13. XcodeLicenseNotAccepted / xcode-select misconfigured
    if let Some(line) = matches.first_line(LineRule::XcodeLicense) {
        out.push(DiagnosisSpec {
            dedup_family: "XcodeLicenseNotAccepted",
            id: "XcodeLicenseNotAccepted".into(),
            severity: ExplainSeverity::Error,
            priority: 93,
            title: "Xcode License Unaccepted or Active Developer Directory Misconfigured",
            root_cause: "xcodebuild cannot run because the Xcode license has not been accepted or xcode-select points to Command Line Tools instead of Xcode.app.".into(),
            excerpt: line,
            suggested_commands: vec![
                "sudo xcode-select -s /Applications/Xcode.app/Contents/Developer".into(),
                "sudo xcodebuild -license accept".into(),
                "xcloom doctor".into(),
            ],
            auto_fix: None,
        });
    }

    // 14. CocoaPodsNotInstalled / sandbox out of sync
    if let Some(line) = matches.first_line(LineRule::CocoaPodsNotInstalled) {
        let podfile_path = repo_root.and_then(|r| find_repo_file_candidates(r, "Podfile"));
        out.push(DiagnosisSpec {
            dedup_family: "CocoaPodsNotInstalled",
            id: "CocoaPodsNotInstalled".into(),
            severity: ExplainSeverity::Error,
            priority: 90,
            title: "CocoaPods Dependencies Missing or Out of Sync",
            root_cause: "Xcode could not open generated Pods xcconfig/manifest files because `pod install` has not been run or Pods/ is out of sync with Podfile.lock.".into(),
            excerpt: line,
            suggested_commands: vec!["pod install".into(), "xcloom build".into()],
            auto_fix: Some(SafeAutoFix::RunPodInstallGuidance { podfile_path }),
        });
    }

    // 15a. A local package path that does not exist. Shares the SwiftPMResolutionFailed family so
    // the generic advice (Package.resolved, Git credentials, cache) is not offered for it.
    if let Some((line, path)) = matches
        .lines
        .iter()
        .find_map(|l| missing_local_package_path(l).map(|p| (*l, p)))
    {
        out.push(DiagnosisSpec {
            dedup_family: "SwiftPMResolutionFailed",
            id: "SwiftPMLocalPackageMissing".into(),
            severity: ExplainSeverity::Error,
            priority: 90,
            title: "Local Swift Package Path Does Not Exist",
            root_cause: format!(
                "The project or Package.swift points to a local package at '{path}', and nothing exists there. Local packages (`.package(path:)`, or a local package reference in the Xcode project or project.yml) are read from disk, so SwiftPM cannot resolve the graph until that directory exists."
            ),
            excerpt: line,
            suggested_commands: vec![
                format!("ls '{path}'"),
                "Restore the package at that path, or fix the path in the Xcode project / project.yml / Package.swift".into(),
                "grep -rn \"path:\" Package.swift project.yml".into(),
            ],
            auto_fix: None,
        });
    }

    // 15. SwiftPMResolutionFailed
    if let Some(line) = matches.first_line(LineRule::SwiftPmResolutionFailed) {
        let package_resolved_path =
            repo_root.and_then(|r| find_repo_file_candidates(r, "Package.resolved"));
        out.push(DiagnosisSpec {
            dedup_family: "SwiftPMResolutionFailed",
            id: "SwiftPMResolutionFailed".into(),
            severity: ExplainSeverity::Error,
            priority: 89,
            title: "Swift Package Manager Dependency Resolution Failed",
            root_cause: "SwiftPM could not resolve packages because Package.resolved is out of sync, remote Git credentials failed, or the local SwiftPM cache is stale.".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcodebuild -resolvePackageDependencies".into(),
                "xcloom disk prune --safe --category swiftpm_cache".into(),
            ],
            auto_fix: Some(SafeAutoFix::VerifySwiftPmResolution {
                package_resolved_path,
            }),
        });
    }

    // 16. SimulatorBootStormOrTimeout / CoreSimulatorService hung
    if let Some(line) = matches.first_line(LineRule::SimulatorBootTimeout) {
        out.push(DiagnosisSpec {
            dedup_family: "SimulatorBootStormOrTimeout",
            id: "SimulatorBootStormOrTimeout".into(),
            severity: ExplainSeverity::Error,
            priority: 91,
            title: "CoreSimulator Boot Timeout or Hung CoreSimulatorService",
            root_cause: "CoreSimulatorService stalled or simulator bootstatus timed out, commonly caused by concurrent full-daemon simulator boots overloading the host.".into(),
            excerpt: line,
            suggested_commands: vec![
                "xcloom sim list".into(),
                "xcloom sim status".into(),
                "xcloom sim boot <UDID>".into(),
                "xcloom disk audit --probe-simctl --category sim_devices_unavailable".into(),
            ],
            auto_fix: None,
        });
    }

    // 18. UnsupportedDirectEngineFallback (Info severity so real compile/sign errors rank first)
    if let Some((excerpt, reason)) = extract_engine_fallback_reason(matches.lines) {
        let root_cause = match reason {
            Some(r) => format!(
                "XCLoom's direct build engine fell back to xcodebuild because of an unsupported construct: {r}."
            ),
            None => "XCLoom's direct build engine detected an unsupported build construct and fell back to xcodebuild.".into(),
        };
        out.push(DiagnosisSpec {
            dedup_family: "UnsupportedDirectEngineFallback",
            id: "UnsupportedDirectEngineFallback".into(),
            severity: ExplainSeverity::Info,
            priority: 70,
            title: "Direct Build Engine Fell Back to xcodebuild",
            root_cause,
            excerpt: &excerpt,
            suggested_commands: vec![
                "xcloom doctor".into(),
                "xcloom build --engine xcodebuild".into(),
            ],
            auto_fix: None,
        });
    }
}

fn collect_catalog_diagnoses(
    lines: &[&str],
    lower_lines: &[String],
    catalog_matches: &[Vec<usize>],
    out: &mut DiagnosisCollector,
) {
    // 19. Single-line catalog entries (see `catalog.rs`).
    for (rule, first) in catalog::all_rules().zip(catalog_matches) {
        let Some(&idx) = first.first() else {
            continue;
        };
        let profile_type = profile_type_for_line(&lower_lines[idx]);
        out.push(DiagnosisSpec {
            dedup_family: rule.id,
            id: rule.reported_id(lines[idx]).into(),
            severity: rule.severity,
            priority: rule.priority,
            title: rule.title,
            root_cause: rule.root_cause.into(),
            excerpt: lines[idx],
            suggested_commands: rule
                .commands
                .iter()
                .map(|c| c.replace("<PROFILE_TYPE>", profile_type))
                .collect(),
            auto_fix: None,
        });
    }
}

fn verify_module_cache_target(target: &Path, repo_root: &Path) -> Result<PathBuf> {
    let leaf = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if leaf != "ModuleCache.noindex" && leaf != "ModuleCache" {
        bail!(
            "refusing to clear '{}': leaf directory must be 'ModuleCache.noindex' or 'ModuleCache'",
            target.display()
        );
    }
    if let Ok(verified) = verify_confined_no_symlink(repo_root, target) {
        return Ok(verified);
    }
    let user_dd = home_dir()
        .join("Library")
        .join("Developer")
        .join("Xcode")
        .join("DerivedData");
    if user_dd.is_dir()
        && let Ok(verified) = verify_confined_no_symlink(&user_dd, target)
    {
        return Ok(verified);
    }
    bail!(
        "refusing to clear '{}': path is outside verified repo_root '{}' and Xcode DerivedData",
        target.display(),
        repo_root.display()
    )
}

fn verify_repo_derived_data_target(target: &Path, repo_root: &Path) -> Result<PathBuf> {
    let leaf = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if leaf != "DerivedData" {
        bail!(
            "refusing to clean '{}': leaf directory must be 'DerivedData'",
            target.display()
        );
    }
    verify_confined_no_symlink(repo_root, target)
}

/// Returns `true` when `dir` directly contains a recognized repository or Apple project marker
/// (`.git`, `Package.swift`, `.xcloom.json`, or a `*.xcodeproj` / `*.xcworkspace` bundle).
pub fn repo_root_has_project_marker(dir: &Path) -> bool {
    for marker in [".git", "Package.swift", ".xcloom.json"] {
        if fs::symlink_metadata(dir.join(marker)).is_ok() {
            return true;
        }
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if (name_str.ends_with(".xcodeproj") || name_str.ends_with(".xcworkspace"))
            && fs::symlink_metadata(entry.path())
                .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        {
            return true;
        }
    }
    false
}

fn require_project_marker(repo_root: &Path, action: &str) -> Result<()> {
    if !repo_root_has_project_marker(repo_root) {
        bail!(
            "refusing {action} in '{}': directory does not contain a valid project marker (.git, Package.swift, .xcloom.json, *.xcodeproj, or *.xcworkspace)",
            repo_root.display()
        );
    }
    Ok(())
}

fn atomic_replace_regular_file(target: &Path, contents: &[u8]) -> Result<()> {
    let meta = fs::symlink_metadata(target)
        .with_context(|| format!("checking target '{}'", target.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!(
            "refusing to overwrite non-regular or symlink file '{}'",
            target.display()
        );
    }
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("target '{}' has no parent", target.display()))?;
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    for _ in 0..16 {
        let mut nonce = [0u8; 8];
        rand::rngs::SysRng
            .try_fill_bytes(&mut nonce)
            .expect("OS CSPRNG failed");
        let tmp = parent.join(format!(".{base}.xcloom-tmp-{}", hex::encode(nonce)));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(mut f) => {
                if let Err(e) = f
                    .write_all(contents)
                    .and_then(|()| crate::fs_safe::sync_to_disk(&f))
                {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
                drop(f);
                if let Err(e) = fs::rename(&tmp, target) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!(
        "failed allocating unique temp file for '{}'",
        target.display()
    )
}

/// Apply an explicitly verified, root-confined [`SafeAutoFix`].
///
/// Refuses any path outside allowed roots, refuses symlinks and `..` traversal, never executes
/// arbitrary shell strings, and creates a backup before any in-place source/project file edit.
pub fn apply_safe_fix(fix: &SafeAutoFix, repo_root: &Path) -> Result<ApplyFixReport> {
    if !repo_root.is_dir() {
        bail!(
            "repo_root '{}' is not an existing directory",
            repo_root.display()
        );
    }
    for comp in repo_root.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "refusing repo_root '{}' containing parent traversal ('..')",
                repo_root.display()
            );
        }
    }

    match fix {
        SafeAutoFix::ClearStaleModuleCache { target_dirs } => {
            let dirs = if target_dirs.is_empty() {
                find_repo_module_cache_dirs(repo_root)
            } else {
                target_dirs.clone()
            };
            if dirs.is_empty() {
                return Ok(ApplyFixReport {
                    fix_kind: fix.kind_name().into(),
                    applied: false,
                    detail: "No confined ModuleCache.noindex directories found to clear. Run `xcloom disk prune --safe --category derived_data` to inspect global DerivedData.".into(),
                    backup_path: None,
                    affected_paths: Vec::new(),
                });
            }
            let mut verified = Vec::with_capacity(dirs.len());
            for d in &dirs {
                let v = verify_module_cache_target(d, repo_root)?;
                guard_no_real_host_user_path_in_tests(&v, "explain::apply_safe_fix");
                verified.push(v);
            }
            let mut removed = Vec::with_capacity(verified.len());
            for v in verified {
                remove_dir_tree_no_follow(&v)?;
                removed.push(v);
            }
            Ok(ApplyFixReport {
                fix_kind: fix.kind_name().into(),
                applied: true,
                detail: format!(
                    "Cleared {} stale module cache directory(ies).",
                    removed.len()
                ),
                backup_path: None,
                affected_paths: removed,
            })
        }

        SafeAutoFix::RunXcloomCleanDerivedData { target_dirs } => {
            require_project_marker(repo_root, "DerivedData cleanup")?;
            let dirs = if target_dirs.is_empty() {
                find_repo_derived_data_dirs(repo_root)
            } else {
                target_dirs.clone()
            };
            if dirs.is_empty() {
                return Ok(ApplyFixReport {
                    fix_kind: fix.kind_name().into(),
                    applied: false,
                    detail: "No repo-local DerivedData directories found. Use `xcloom disk prune --safe --category derived_data` for global Xcode DerivedData.".into(),
                    backup_path: None,
                    affected_paths: Vec::new(),
                });
            }
            let mut verified = Vec::with_capacity(dirs.len());
            for d in &dirs {
                let v = verify_repo_derived_data_target(d, repo_root)?;
                guard_no_real_host_user_path_in_tests(&v, "explain::apply_safe_fix");
                verified.push(v);
            }
            let mut removed = Vec::with_capacity(verified.len());
            for v in verified {
                remove_dir_tree_no_follow(&v)?;
                removed.push(v);
            }
            Ok(ApplyFixReport {
                fix_kind: fix.kind_name().into(),
                applied: true,
                detail: format!(
                    "Cleaned {} repo-local DerivedData directory(ies).",
                    removed.len()
                ),
                backup_path: None,
                affected_paths: removed,
            })
        }

        SafeAutoFix::DisableUserScriptSandboxingCheck {
            candidate_files,
            dry_run_only,
        } => {
            require_project_marker(repo_root, "user-script sandboxing project edit")?;
            let files = if candidate_files.is_empty() {
                find_sandboxing_candidate_files(repo_root)
            } else {
                candidate_files.clone()
            };
            if files.is_empty() {
                return Ok(ApplyFixReport {
                    fix_kind: fix.kind_name().into(),
                    applied: false,
                    detail: "No project.pbxproj or .xcconfig files with `ENABLE_USER_SCRIPT_SANDBOXING = YES` found under repo_root.".into(),
                    backup_path: None,
                    affected_paths: Vec::new(),
                });
            }

            let mut verified_files = Vec::with_capacity(files.len());
            for f in &files {
                let leaf = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if leaf != "project.pbxproj" && !leaf.ends_with(".xcconfig") {
                    bail!(
                        "refusing to inspect/patch '{}': only project.pbxproj and *.xcconfig are allowed",
                        f.display()
                    );
                }
                let vf = verify_confined_no_symlink(repo_root, f)?;
                guard_no_real_host_user_path_in_tests(&vf, "explain::apply_safe_fix");
                verified_files.push(vf);
            }

            let mut preview_lines = Vec::new();
            let mut matched_files = Vec::new();
            let mut first_backup: Option<PathBuf> = None;

            for vf in &verified_files {
                let raw = fs::read_to_string(vf)
                    .with_context(|| format!("reading '{}'", vf.display()))?;
                let mut file_hits = Vec::new();
                for (idx, line) in raw.lines().enumerate() {
                    if line_has_user_script_sandboxing_yes(line) {
                        file_hits.push((idx + 1, line.to_string()));
                    }
                }
                if file_hits.is_empty() {
                    continue;
                }
                matched_files.push(vf.clone());
                preview_lines.push(format!("--- {}", vf.display()));
                for (ln, line) in &file_hits {
                    preview_lines.push(format!("- L{ln}: {}", line.trim()));
                    preview_lines.push(format!(
                        "+ L{ln}: {}",
                        disable_user_script_sandboxing_in_text(line.trim())
                    ));
                }
                if !*dry_run_only {
                    let backup = crate::fs_safe::write_repo_backup(repo_root, vf, raw.as_bytes())?;
                    if first_backup.is_none() {
                        first_backup = Some(backup);
                    }
                    let updated = disable_user_script_sandboxing_in_text(&raw);
                    atomic_replace_regular_file(vf, updated.as_bytes())?;
                }
            }

            if matched_files.is_empty() {
                return Ok(ApplyFixReport {
                    fix_kind: fix.kind_name().into(),
                    applied: false,
                    detail: "Inspected candidate files; none currently set `ENABLE_USER_SCRIPT_SANDBOXING = YES`.".into(),
                    backup_path: None,
                    affected_paths: Vec::new(),
                });
            }

            if *dry_run_only {
                Ok(ApplyFixReport {
                    fix_kind: fix.kind_name().into(),
                    applied: false,
                    detail: format!(
                        "Dry-run patch preview ({} file(s); no files modified):\n{}",
                        matched_files.len(),
                        preview_lines.join("\n")
                    ),
                    backup_path: None,
                    affected_paths: matched_files,
                })
            } else {
                Ok(ApplyFixReport {
                    fix_kind: fix.kind_name().into(),
                    applied: true,
                    detail: format!(
                        "Updated `ENABLE_USER_SCRIPT_SANDBOXING = NO` in {} file(s) with backup:\n{}",
                        matched_files.len(),
                        preview_lines.join("\n")
                    ),
                    backup_path: first_backup,
                    affected_paths: matched_files,
                })
            }
        }

        SafeAutoFix::RunPodInstallGuidance { podfile_path } => {
            let resolved = match podfile_path {
                Some(p) => Some(verify_confined_no_symlink(repo_root, p)?),
                None => find_repo_file_candidates(repo_root, "Podfile"),
            };
            let detail = match &resolved {
                Some(pf) => {
                    let pod_dir = pf.parent().unwrap_or(repo_root);
                    let has_gemfile = pod_dir.join("Gemfile").is_file();
                    let has_manifest = pod_dir.join("Pods/Manifest.lock").is_file();
                    let cmd = if has_gemfile {
                        "bundle exec pod install"
                    } else {
                        "pod install"
                    };
                    format!(
                        "Found Podfile at '{}' (Pods/Manifest.lock present: {has_manifest}). Run `{cmd}` in '{}'.",
                        pf.display(),
                        pod_dir.display()
                    )
                }
                None => "No Podfile found under repo_root; verify your CocoaPods workspace root and run `pod install`.".into(),
            };
            Ok(ApplyFixReport {
                fix_kind: fix.kind_name().into(),
                applied: false,
                detail,
                backup_path: None,
                affected_paths: resolved.into_iter().collect(),
            })
        }

        SafeAutoFix::VerifySwiftPmResolution {
            package_resolved_path,
        } => {
            let resolved = match package_resolved_path {
                Some(p) => Some(verify_confined_no_symlink(repo_root, p)?),
                None => find_repo_file_candidates(repo_root, "Package.resolved"),
            };
            let detail = match &resolved {
                Some(pr) => match fs::read_to_string(pr) {
                    Ok(txt) => match serde_json::from_str::<serde_json::Value>(&txt) {
                        Ok(_) => format!(
                            "Verified '{}' is valid JSON. Run `xcodebuild -resolvePackageDependencies` to refresh pins.",
                            pr.display()
                        ),
                        Err(err) => format!(
                            "'{}' failed JSON parse ({err}). Repair or regenerate it via `xcodebuild -resolvePackageDependencies`.",
                            pr.display()
                        ),
                    },
                    Err(err) => format!("Unable to read '{}': {err}", pr.display()),
                },
                None => "No Package.resolved found under repo_root; run `xcodebuild -resolvePackageDependencies`.".into(),
            };
            Ok(ApplyFixReport {
                fix_kind: fix.kind_name().into(),
                applied: false,
                detail,
                backup_path: None,
                affected_paths: resolved.into_iter().collect(),
            })
        }
    }
}

/// Render a compact single-line hint footer suitable for appending to failed `xcloom` commands:
/// `Hint: <root_cause> -> <command>`.
pub fn render_explain_footer(report: &ExplainReport) -> Option<String> {
    if !report.matched {
        return None;
    }
    let primary = report.diagnoses.first()?;
    let cmd = primary
        .suggested_commands
        .first()
        .map(|s| s.as_str())
        .unwrap_or("xcloom explain");
    let cause_one_line: String = primary
        .root_cause
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let cmd_one_line: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(format!("Hint: {cause_one_line} -> {cmd_one_line}"))
}

/// Render a human-readable multi-line explanation for [`ExplainReport`].
pub fn render_explain_human(report: &ExplainReport) -> String {
    if !report.matched {
        if report.raw_error_count > 0 {
            return format!(
                "No catalog entry matched the {} error(s) in this text. {}",
                report.raw_error_count,
                catalog::COVERAGE_NOTE
            );
        }
        return format!("No catalog entry matched. {}", catalog::COVERAGE_NOTE);
    }

    let mut sections = Vec::with_capacity(report.diagnoses.len());
    for (idx, d) in report.diagnoses.iter().enumerate() {
        let mut lines = Vec::new();
        lines.push(format!(
            "{}. [{}] {} ({})",
            idx + 1,
            d.severity.label(),
            d.title,
            d.id
        ));
        lines.push(format!("   Root cause: {}", d.root_cause));
        lines.push(format!("   Matched:    {}", d.matched_excerpt));
        if !d.suggested_commands.is_empty() {
            lines.push("   Fix steps:".to_string());
            for cmd in &d.suggested_commands {
                lines.push(format!("     - {cmd}"));
            }
        }
        if let Some(ref fix) = d.auto_fix {
            lines.push(format!(
                "   Safe auto-fix available: `{}` (run with `--apply`)",
                fix.kind_name()
            ));
        }
        sections.push(lines.join("\n"));
    }
    sections.join("\n\n")
}

/// Render [`ExplainReport`] as pretty-printed JSON.
pub fn render_explain_json(report: &ExplainReport) -> Result<String> {
    serde_json::to_string_pretty(report).context("serializing ExplainReport as JSON")
}

#[cfg(test)]
mod tests;
