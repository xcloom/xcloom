//! Differential archive/IPA verification and repository reliability checklist (`xcloom verify`).

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::{is_ignored_workspace_dir, is_ignored_workspace_rel_path};
use xcloom_pack::{diff_ipas, diff_xcarchives, ArchiveDiffOptions, ArchiveDiffReport};

#[derive(Subcommand, Clone)]
pub enum VerifySub {
    /// Compare two .xcarchive bundles file by file (contents, permissions, Info.plist, binaries, signatures)
    DiffArchive {
        #[arg(help = "Baseline .xcarchive path")]
        lhs: PathBuf,
        #[arg(help = ".xcarchive path to compare against the baseline")]
        rhs: PathBuf,
        #[arg(
            long = "ignore-plist-key",
            help = "Info.plist key to leave out of the comparison (repeatable)"
        )]
        ignore_plist_keys: Vec<String>,
        #[arg(
            long = "no-codesign",
            help = "Skip `/usr/bin/codesign --verify --deep --strict` check"
        )]
        no_codesign: bool,
        #[arg(
            long = "verify-codesign",
            help = "Explicitly verify codesign & entitlements (enabled by default)"
        )]
        verify_codesign: bool,
        #[arg(long, help = "Print the comparison report as JSON")]
        json: bool,
    },
    /// Compare two .ipa files (or two unpacked .app bundles) file by file (contents, binaries, Info.plist, provisioning profile, signatures)
    DiffIpa {
        #[arg(help = "Baseline .ipa file or .app directory")]
        lhs: PathBuf,
        #[arg(
            help = ".ipa file or .app directory to compare against the baseline (same kind as the baseline)"
        )]
        rhs: PathBuf,
        #[arg(
            long = "ignore-plist-key",
            help = "Info.plist key to leave out of the comparison (repeatable)"
        )]
        ignore_plist_keys: Vec<String>,
        #[arg(
            long = "no-codesign",
            help = "Skip `/usr/bin/codesign --verify --deep --strict` check"
        )]
        no_codesign: bool,
        #[arg(
            long = "verify-codesign",
            help = "Explicitly verify codesign & entitlements (enabled by default)"
        )]
        verify_codesign: bool,
        #[arg(long, help = "Print the comparison report as JSON")]
        json: bool,
    },
    /// Check a change against the base branch's reliability checklist and flag weakened or skipped tests
    Checklist {
        #[arg(long, default_value = ".", help = "Git repository to check")]
        repo: PathBuf,
        #[arg(
            long,
            default_value = "HEAD",
            help = "Git ref to diff against; the checklist rules are read from this ref"
        )]
        base: String,
        #[arg(
            long = "allow-local-rules",
            help = "Allow loading working-tree checklist instead of immutable `<base>` ref"
        )]
        allow_local_rules: bool,
        #[arg(long, help = "Print the checklist report as JSON")]
        json: bool,
    },
    /// Run a single-command PR verification loop (checklist, build/test, and optional xray/matrix/diff-ui/preflight/upload)
    Pr(Box<crate::verify_pr::VerifyPrArgs>),
    /// Two-tier Direct Engine vs native xcodebuild parity check (--fast preview or --full 4D equivalence) with optional --redact-report
    Parity(Box<crate::verify_parity::VerifyParityArgs>),
    /// Check single-sided structural and installability invariants (INV-001..INV-011) on an unpacked .app bundle
    BundleInvariants {
        #[arg(help = "Unpacked .app bundle directory to verify")]
        path: PathBuf,
        #[arg(long, help = "Print the invariant report as JSON")]
        json: bool,
    },
}

// ---------------------------------------------------------------------------
// 1. `xcloom ota` Implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ChecklistRuleItem {
    pub id: String,
    pub title: String,
    pub path_patterns: Vec<String>,
    pub diff_patterns: Vec<String>,
    pub incident: String,
    pub check_hint: String,
    pub test_filter: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ChecklistRuleFile {
    version: u32,
    items: Vec<ChecklistRuleItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggeredChecklistItem {
    pub id: String,
    pub title: String,
    pub score: usize,
    pub matched_paths: Vec<String>,
    pub matched_tokens: Vec<String>,
    pub incident: String,
    pub check_hint: String,
    pub test_filter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GamingFinding {
    pub kind: String,
    pub file: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecklistVerifyReport {
    #[serde(default)]
    pub ok: bool,
    pub passed: bool,
    pub base: String,
    pub rules_source: String,
    pub changed_files: Vec<String>,
    pub triggered_count: usize,
    pub triggered_items: Vec<TriggeredChecklistItem>,
    pub warnings: Vec<String>,
    pub gaming_findings: Vec<GamingFinding>,
}

pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == text {
        return true;
    }
    if !pattern.contains('*') {
        return text == pattern || text.starts_with(&format!("{pattern}/"));
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.is_empty() {
        return true;
    }
    let mut pos = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !text.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if idx + 1 == parts.len() {
            if !text[pos..].ends_with(part) {
                return false;
            }
            pos = text.len();
        } else if let Some(found) = text[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

pub(crate) fn run_git_checked(repo: &Path, args: &[&str], context_desc: &str) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .with_context(|| format!("spawning git for {context_desc} in {}", repo.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr = stderr.trim();
        return Err(crate::output::CliError::err(
            "git_command_failed",
            format!(
                "git {context_desc} failed in {} ({}): {}",
                repo.display(),
                out.status,
                if stderr.is_empty() {
                    "no stderr output"
                } else {
                    stderr
                }
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn resolve_base_commit(repo: &Path, base: &str) -> Result<String> {
    let base_trimmed = base.trim();
    if base_trimmed.is_empty() || base_trimmed.starts_with('-') {
        return Err(crate::output::CliError::err(
            "invalid_base_ref",
            format!("invalid --base git commit ref '{base}'"),
        ));
    }
    let commit_spec = format!("{base_trimmed}^{{commit}}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", &commit_spec])
        .output()
        .with_context(|| {
            format!(
                "running git rev-parse for --base '{base_trimmed}' in {}",
                repo.display()
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr = stderr.trim();
        let detail = if stderr.is_empty() {
            "ref does not resolve to a commit (verify the ref exists or fetch base history in a shallow clone)"
        } else {
            stderr
        };
        return Err(crate::output::CliError::err(
            "invalid_base_ref",
            format!(
                "cannot resolve --base ref '{base_trimmed}' to a valid commit in {}: {detail}",
                repo.display()
            ),
        ));
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.is_empty() {
        return Err(crate::output::CliError::err(
            "invalid_base_ref",
            format!(
                "cannot resolve --base ref '{base_trimmed}' to a valid commit in {}",
                repo.display()
            ),
        ));
    }
    Ok(sha)
}

fn git_show_text(repo: &Path, spec: &str) -> Result<String> {
    run_git_checked(repo, &["show", spec], &format!("show {spec}"))
}

pub(crate) fn parse_porcelain_path(line: &str) -> Option<(&str, String)> {
    if line.len() < 4 {
        return None;
    }
    let status = &line[..2];
    let raw_p = line[3..].trim();
    let final_p = if let Some((_, rhs)) = raw_p.split_once(" -> ") {
        rhs.trim()
    } else {
        raw_p
    };
    let unquoted = final_p.trim_matches('"').to_string();
    (!unquoted.is_empty()).then_some((status, unquoted))
}

/// Strip `//` comments and string/char literals from a single Rust line so anti-gaming checks
/// inspect actual syntax tokens without false positives on string fixtures.
fn strip_rust_line_comments_and_strings(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        // Raw string literal `r#"..."#` / `r"..."`
        if bytes[i] == b'r' {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                out.push_str("\"\"");
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"'
                        && j + hashes < bytes.len()
                        && bytes[j + 1..j + 1 + hashes].iter().all(|&b| b == b'#')
                    {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn extract_bracket_attrs_compact(code: &str) -> Vec<String> {
    let mut attrs = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1] == b'[' {
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'[' {
                    depth += 1;
                } else if bytes[j] == b']' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth == 0 {
                let inner: String = code[i + 2..j - 1]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                attrs.push(inner);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    attrs
}

pub(crate) fn line_has_test_attr(line: &str) -> bool {
    let clean = strip_rust_line_comments_and_strings(line);
    for attr in extract_bracket_attrs_compact(&clean) {
        if attr == "test"
            || attr.starts_with("test(")
            || attr.ends_with("::test")
            || attr.contains("::test(")
        {
            return true;
        }
    }
    false
}

pub(crate) fn line_has_ignore_attr(line: &str) -> bool {
    let clean = strip_rust_line_comments_and_strings(line);
    for attr in extract_bracket_attrs_compact(&clean) {
        if attr == "ignore" || attr.starts_with("ignore(") || attr.starts_with("ignore=") {
            return true;
        }
        // Catch `#[cfg_attr(..., ignore)]` and `#[cfg_attr(..., ignore = "...")]` (`verifier` #3)
        if let Some(inner) = attr
            .strip_prefix("cfg_attr(")
            .and_then(|s| s.strip_suffix(')'))
            && let Some((_, rhs)) = inner.rsplit_once(',')
            && (rhs == "ignore" || rhs.starts_with("ignore(") || rhs.starts_with("ignore="))
        {
            return true;
        }
    }
    false
}

fn line_has_cfg_test_attr(line: &str) -> bool {
    let clean = strip_rust_line_comments_and_strings(line);
    extract_bracket_attrs_compact(&clean)
        .iter()
        .any(|a| a == "cfg(test)" || a.starts_with("cfg(all(test,") || a.ends_with(",test))"))
}

fn collect_sleep_aliases_from_line(clean: &str, aliases: &mut BTreeSet<String>) {
    let trimmed = clean.trim();
    // Catch `use std::thread::sleep as nap;` or `use tokio::time::{sleep as nap};`
    if (trimmed.contains("use ") || trimmed.contains("::sleep")) && trimmed.contains("sleep") {
        let tokens: Vec<&str> = trimmed
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
            .filter(|t| !t.is_empty())
            .collect();
        for w in tokens.windows(3) {
            if (w[0] == "sleep" || w[0].ends_with("::sleep")) && w[1] == "as" {
                let alias = w[2].trim_matches(':');
                if !alias.is_empty() && alias != "_" {
                    aliases.insert(alias.to_string());
                }
            }
        }
    }
    // Catch `let nap = std::thread::sleep;` / `let nap = tokio::time::sleep;`
    if let Some(rest) = trimmed.strip_prefix("let ")
        && let Some((lhs, rhs)) = rest.split_once('=')
    {
        let rhs_compact: String = rhs
            .trim_end_matches(';')
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if rhs_compact == "sleep" || rhs_compact.ends_with("::sleep") {
            let ident = lhs
                .trim()
                .trim_start_matches("mut ")
                .split(':')
                .next()
                .unwrap_or("")
                .trim();
            if !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                aliases.insert(ident.to_string());
            }
        }
    }
}

pub(crate) fn line_has_sleep_or_alias_call(line: &str, aliases: &BTreeSet<String>) -> bool {
    let clean = strip_rust_line_comments_and_strings(line);
    let compact: String = clean.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return false;
    }
    for needle in [
        "std::thread::sleep(",
        "thread::sleep(",
        "tokio::time::sleep(",
        "time::sleep(",
    ] {
        if compact.contains(needle) {
            return true;
        }
    }
    for (idx, _) in compact.match_indices("sleep(") {
        let prev_is_ident = idx > 0
            && (compact.as_bytes()[idx - 1].is_ascii_alphanumeric()
                || compact.as_bytes()[idx - 1] == b'_');
        if !prev_is_ident {
            return true;
        }
    }
    for alias in aliases {
        let pat = format!("{alias}(");
        for (idx, _) in compact.match_indices(&pat) {
            let prev_is_ident = idx > 0
                && (compact.as_bytes()[idx - 1].is_ascii_alphanumeric()
                    || compact.as_bytes()[idx - 1] == b'_');
            if !prev_is_ident {
                return true;
            }
        }
    }
    false
}

/// Compute 1-based line numbers inside `#[cfg(test)]` items of a Rust file on disk so hunks
/// deep inside large `#[cfg(test)] mod tests` blocks are always recognized as test code!
pub(crate) fn compute_cfg_test_line_ranges(src: &str) -> (Vec<(usize, usize)>, BTreeSet<String>) {
    let mut ranges = Vec::new();
    let mut aliases = BTreeSet::new();
    let mut pending_cfg_test = false;
    let mut active_start: Option<(usize, i32)> = None;
    let mut brace_depth: i32 = 0;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_rust_line_comments_and_strings(raw_line);
        if active_start.is_some() || pending_cfg_test {
            collect_sleep_aliases_from_line(&clean, &mut aliases);
        }
        if active_start.is_none() && line_has_cfg_test_attr(raw_line) {
            pending_cfg_test = true;
        }

        let opens = clean.chars().filter(|&c| c == '{').count() as i32;
        let closes = clean.chars().filter(|&c| c == '}').count() as i32;
        if pending_cfg_test && opens > 0 {
            active_start = Some((line_no, brace_depth));
            pending_cfg_test = false;
        }
        brace_depth += opens - closes;
        if let Some((start_ln, base_depth)) = active_start {
            if brace_depth <= base_depth {
                ranges.push((start_ln, line_no));
                active_start = None;
            }
        } else if pending_cfg_test
            && clean.trim_end().ends_with(';')
            && !line_has_cfg_test_attr(raw_line)
        {
            ranges.push((line_no, line_no));
            pending_cfg_test = false;
        }
    }
    if let Some((start_ln, _)) = active_start {
        ranges.push((start_ln, src.lines().count().max(start_ln)));
    }
    (ranges, aliases)
}

fn parse_unified_hunk_new_start(hunk_header: &str) -> Option<usize> {
    let after = hunk_header.strip_prefix("@@ ")?;
    let plus_idx = after.find('+')?;
    let rest = &after[plus_idx + 1..];
    let num_s: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_s.parse::<usize>().ok()
}

fn is_rust_test_file_path(rel: &str) -> bool {
    rel.ends_with(".rs")
        && (rel.contains("/tests/") || rel.starts_with("tests/") || rel.ends_with("_test.rs"))
}

fn is_swift_test_file_path(rel: &str) -> bool {
    rel.ends_with(".swift")
        && (rel.contains("Tests/") || rel.starts_with("Tests/") || rel.ends_with("Tests.swift"))
}

/// Strip Swift `//` line comments and double-quoted string literals from a single line so Swift
/// test-skip checks inspect real syntax tokens without false positives on comments or string data.
fn strip_swift_line_comments_and_strings(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn line_adds_swift_test_skip(added: &str) -> bool {
    let stripped = strip_swift_line_comments_and_strings(added);
    let compact: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return false;
    }
    compact.contains("XCTSkip(")
        || compact.contains("XCTSkipIf(")
        || compact.contains("XCTSkipUnless(")
        || compact.contains(".disabled(")
        || compact.contains(".enabled(if:")
}

pub(crate) fn env_truthy(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub const PROTECTED_GOVERNANCE_PATHS: &[&str] = &[
    "REVIEW.md",
    "architecture/reliability-checklist.json",
    "scripts/verify-gate.sh",
    ".github/workflows/ci.yml",
];

pub fn evaluate_checklist(
    repo: &Path,
    base: &str,
    allow_local_rules: bool,
) -> Result<ChecklistVerifyReport> {
    evaluate_checklist_with_options(repo, base, allow_local_rules, false)
}

pub(crate) fn evaluate_checklist_with_options(
    repo: &Path,
    base: &str,
    allow_local_rules: bool,
    allow_missing_rules_file: bool,
) -> Result<ChecklistVerifyReport> {
    let repo_real = crate::project_detect::resolve_repo_dir(repo)?;
    let base_trimmed = base.trim();
    let resolved_base = resolve_base_commit(&repo_real, base)?;

    let mut warnings = Vec::new();
    let mut gaming_findings = Vec::new();
    let rule_edit_allowed = allow_local_rules;

    let mut ls_tree_args = vec!["ls-tree", "-r", "--name-only", resolved_base.as_str(), "--"];
    ls_tree_args.extend_from_slice(PROTECTED_GOVERNANCE_PATHS);
    let ls_tree_stdout = run_git_checked(
        &repo_real,
        &ls_tree_args,
        &format!("ls-tree against --base '{base_trimmed}'"),
    )?;
    let base_protected_present: BTreeSet<String> = ls_tree_stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();

    let base_checklist_spec = format!("{base_trimmed}:architecture/reliability-checklist.json");
    let resolved_checklist_spec =
        format!("{resolved_base}:architecture/reliability-checklist.json");
    let base_has_checklist =
        base_protected_present.contains("architecture/reliability-checklist.json");

    let mut changed_set = BTreeSet::new();
    let mut untracked_files = Vec::new();

    let diff_names_stdout = run_git_checked(
        &repo_real,
        &[
            "diff",
            "--no-ext-diff",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--name-only",
            resolved_base.as_str(),
            "--",
        ],
        &format!("diff --name-only against --base '{base_trimmed}'"),
    )?;
    for l in diff_names_stdout.lines() {
        let t = l.trim();
        if !t.is_empty() {
            changed_set.insert(t.to_string());
        }
    }

    let porcelain_stdout = run_git_checked(&repo_real, &["status", "--porcelain"], "status")?;
    for l in porcelain_stdout.lines() {
        if let Some((st, p)) = parse_porcelain_path(l) {
            let clean_p = p.trim_end_matches('/');
            if st == "??" {
                if is_ignored_workspace_rel_path(clean_p) {
                    continue;
                }
                let full = repo_real.join(clean_p);
                if full.is_dir() {
                    collect_untracked_dir_files(&repo_real, &full, &mut untracked_files);
                } else {
                    untracked_files.push(clean_p.to_string());
                    changed_set.insert(clean_p.to_string());
                }
            } else {
                changed_set.insert(clean_p.to_string());
            }
        }
    }
    for uf in &untracked_files {
        changed_set.insert(uf.clone());
    }

    // Fail closed (`verifier` #3 / `redteam` #15 / `#O-5`) on governance rule edits unless explicitly authorized
    for &protected_rel in PROTECTED_GOVERNANCE_PATHS {
        if !base_protected_present.contains(protected_rel) {
            continue;
        }
        if !repo_real.join(protected_rel).is_file() {
            gaming_findings.push(GamingFinding {
                kind: "deleted_gate_file".into(),
                file: protected_rel.into(),
                detail: format!("working tree deleted {protected_rel} present on base '{base}'"),
            });
        } else if changed_set.contains(protected_rel) {
            warnings.push(format!(
                "working tree modifies {protected_rel} relative to '{base}'"
            ));
            if !rule_edit_allowed {
                gaming_findings.push(GamingFinding {
                    kind: "governance_tamper".into(),
                    file: protected_rel.into(),
                    detail: format!(
                        "working tree modifies protected {protected_rel} (pass --allow-local-rules or XCLOOM_ALLOW_RULE_EDIT=1 if authorized)"
                    ),
                });
            }
        }
    }

    let (rules_source, parsed_rules) = if !rule_edit_allowed && base_has_checklist {
        let txt = git_show_text(&repo_real, &resolved_checklist_spec).with_context(|| {
            format!("failed reading immutable checklist from '{base_checklist_spec}'")
        })?;
        let src = format!("git:{base_checklist_spec}");
        let parsed: ChecklistRuleFile = serde_json::from_str(&txt)
            .with_context(|| format!("parsing checklist JSON from {src}"))?;
        (src, parsed)
    } else if !base_has_checklist && allow_missing_rules_file && !rule_edit_allowed {
        warnings.push(
            "architecture/reliability-checklist.json not found on base; ran built-in governance and test-gaming checks"
                .to_string(),
        );
        (
            "builtin:no-checklist-file".to_string(),
            ChecklistRuleFile {
                version: 1,
                items: Vec::new(),
            },
        )
    } else {
        let local_p = repo_real.join("architecture/reliability-checklist.json");
        if !local_p.is_file() {
            if allow_missing_rules_file {
                warnings.push(
                    "architecture/reliability-checklist.json not found on base or working tree; ran built-in governance and test-gaming checks"
                        .to_string(),
                );
                (
                    "builtin:no-checklist-file".to_string(),
                    ChecklistRuleFile {
                        version: 1,
                        items: Vec::new(),
                    },
                )
            } else {
                bail!(
                    "missing architecture/reliability-checklist.json on both base '{base}' and working tree {}",
                    repo_real.display()
                );
            }
        } else {
            let txt = fs::read_to_string(&local_p)?;
            let src = "working-tree:architecture/reliability-checklist.json".to_string();
            let parsed: ChecklistRuleFile = serde_json::from_str(&txt)
                .with_context(|| format!("parsing checklist JSON from {src}"))?;
            (src, parsed)
        }
    };
    if parsed_rules.version != 1 {
        bail!(
            "unsupported reliability-checklist.json version {}",
            parsed_rules.version
        );
    }

    let mut diff_text = run_git_checked(
        &repo_real,
        &[
            "diff",
            "--no-ext-diff",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-U0",
            resolved_base.as_str(),
            "--",
        ],
        &format!("diff -U0 against --base '{base_trimmed}'"),
    )?;

    for uf in &untracked_files {
        if uf.ends_with(".rs")
            || uf.ends_with(".swift")
            || uf.ends_with("Cargo.toml")
            || uf.ends_with(".sh")
        {
            let full = repo_real.join(uf);
            if let Ok(meta) = fs::symlink_metadata(&full)
                && meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() <= 512 * 1024
                && let Ok(content) = fs::read_to_string(&full)
            {
                diff_text.push_str(&format!(
                    "\ndiff --git a/{uf} b/{uf}\n+++ b/{uf}\n@@ -0,0 +1 @@\n"
                ));
                for l in content.lines() {
                    diff_text.push('+');
                    diff_text.push_str(l);
                    diff_text.push('\n');
                }
            }
        }
    }

    // Precompute `#[cfg(test)]` line ranges + `sleep` aliases for modified `.rs` files on disk
    type CfgTestFileMeta = (Vec<(usize, usize)>, BTreeSet<String>);
    let mut cfg_test_meta_by_file: BTreeMap<String, CfgTestFileMeta> = BTreeMap::new();
    for cf in &changed_set {
        if cf.ends_with(".rs") {
            let fp = repo_real.join(cf);
            if let Ok(src) = fs::read_to_string(&fp) {
                cfg_test_meta_by_file.insert(cf.clone(), compute_cfg_test_line_ranges(&src));
            }
        }
    }

    let mut added_tests = 0usize;
    let mut deleted_tests = 0usize;
    let mut cur_file = String::new();
    let mut cur_new_line: usize = 0;
    let mut hunk_in_tests_mod = false;
    let mut diff_sleep_aliases: BTreeSet<String> = BTreeSet::new();
    let mut removed_doctest_false: BTreeSet<String> = BTreeSet::new();
    let mut added_doctest_false: BTreeSet<String> = BTreeSet::new();
    let mut diff_body_lines = String::new();

    for line in diff_text.lines() {
        if line.starts_with("diff --git ") {
            cur_file.clear();
            cur_new_line = 0;
            hunk_in_tests_mod = false;
            diff_sleep_aliases.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ b/") {
            cur_file = rest.trim().to_string();
            cur_new_line = 0;
            hunk_in_tests_mod = false;
            diff_sleep_aliases.clear();
            if is_rust_test_file_path(&cur_file)
                && let Ok(src) = fs::read_to_string(repo_real.join(&cur_file))
            {
                for l in src.lines() {
                    collect_sleep_aliases_from_line(
                        &strip_rust_line_comments_and_strings(l),
                        &mut diff_sleep_aliases,
                    );
                }
            }
            continue;
        }
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }
        if line.starts_with("@@ ") {
            cur_new_line = parse_unified_hunk_new_start(line).unwrap_or(1);
            hunk_in_tests_mod = line.contains("mod tests") || line_has_cfg_test_attr(line);
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            let this_line_no = cur_new_line;
            cur_new_line = cur_new_line.saturating_add(1);

            diff_body_lines.push_str(added);
            diff_body_lines.push('\n');
            if added.contains("mod tests") || line_has_cfg_test_attr(added) {
                hunk_in_tests_mod = true;
            }
            if cur_file.ends_with(".rs") {
                let clean_added = strip_rust_line_comments_and_strings(added);
                collect_sleep_aliases_from_line(&clean_added, &mut diff_sleep_aliases);

                if line_has_test_attr(added) {
                    added_tests += 1;
                }
                if line_has_ignore_attr(added) {
                    gaming_findings.push(GamingFinding {
                        kind: "added_ignore".into(),
                        file: cur_file.clone(),
                        detail: format!(
                            "newly added #[ignore] / cfg_attr(..., ignore) attribute: `{}`",
                            added.trim()
                        ),
                    });
                }

                let in_disk_cfg_test =
                    cfg_test_meta_by_file
                        .get(&cur_file)
                        .is_some_and(|(ranges, _)| {
                            ranges
                                .iter()
                                .any(|&(lo, hi)| this_line_no >= lo && this_line_no <= hi)
                        });
                let mut combined_aliases = diff_sleep_aliases.clone();
                if let Some((_, file_aliases)) = cfg_test_meta_by_file.get(&cur_file) {
                    combined_aliases.extend(file_aliases.iter().cloned());
                }

                if (is_rust_test_file_path(&cur_file) || hunk_in_tests_mod || in_disk_cfg_test)
                    && line_has_sleep_or_alias_call(added, &combined_aliases)
                {
                    gaming_findings.push(GamingFinding {
                        kind: "added_test_sleep".into(),
                        file: cur_file.clone(),
                        detail: format!(
                            "newly added wall-clock sleep in test code: `{}`",
                            added.trim()
                        ),
                    });
                }
            } else if is_swift_test_file_path(&cur_file) && line_adds_swift_test_skip(added) {
                gaming_findings.push(GamingFinding {
                    kind: "added_test_skip".into(),
                    file: cur_file.clone(),
                    detail: format!("newly added Swift test skip/disable: `{}`", added.trim()),
                });
            } else if cur_file.ends_with("Cargo.toml")
                && cur_file != "crates/xcloom-cli/Cargo.toml"
                && added.replace(' ', "").contains("doctest=false")
            {
                added_doctest_false.insert(cur_file.clone());
            }
        } else if let Some(removed) = line.strip_prefix('-') {
            diff_body_lines.push_str(removed);
            diff_body_lines.push('\n');
            if cur_file.ends_with(".rs") && line_has_test_attr(removed) {
                deleted_tests += 1;
            } else if cur_file.ends_with("Cargo.toml")
                && cur_file != "crates/xcloom-cli/Cargo.toml"
                && removed.replace(' ', "").contains("doctest=false")
            {
                removed_doctest_false.insert(cur_file.clone());
            }
        } else if line.starts_with(' ') {
            cur_new_line = cur_new_line.saturating_add(1);
        }
    }

    if deleted_tests > added_tests {
        gaming_findings.push(GamingFinding {
            kind: "net_test_deletion".into(),
            file: "*".into(),
            detail: format!(
                "net deletion of #[test] functions ({deleted_tests} deleted > {added_tests} added)"
            ),
        });
    }
    for toml_f in removed_doctest_false.difference(&added_doctest_false) {
        gaming_findings.push(GamingFinding {
            kind: "removed_lib_doctest_false".into(),
            file: toml_f.clone(),
            detail: format!("removed `doctest = false` from library crate {toml_f}"),
        });
    }

    let changed_files: Vec<String> = changed_set.into_iter().collect();
    let mut scored_items: Vec<TriggeredChecklistItem> = Vec::new();

    for rule in &parsed_rules.items {
        let mut matched_paths = Vec::new();
        for cf in &changed_files {
            if rule.path_patterns.iter().any(|pat| wildcard_match(pat, cf)) {
                matched_paths.push(cf.clone());
            }
        }
        let mut matched_tokens = Vec::new();
        for tok in &rule.diff_patterns {
            if !tok.is_empty() && diff_body_lines.contains(tok.as_str()) {
                matched_tokens.push(tok.clone());
            }
        }
        let score = matched_paths.len() * 2 + matched_tokens.len();
        if score > 0 {
            scored_items.push(TriggeredChecklistItem {
                id: rule.id.clone(),
                title: rule.title.clone(),
                score,
                matched_paths,
                matched_tokens,
                incident: rule.incident.clone(),
                check_hint: rule.check_hint.clone(),
                test_filter: rule.test_filter.clone(),
            });
        }
    }

    scored_items.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    scored_items.truncate(10);

    let passed = gaming_findings.is_empty();
    Ok(ChecklistVerifyReport {
        ok: passed,
        passed,
        base: base.to_string(),
        rules_source,
        changed_files,
        triggered_count: scored_items.len(),
        triggered_items: scored_items,
        warnings,
        gaming_findings,
    })
}

fn collect_untracked_dir_files(repo_root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        if sm.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if is_ignored_workspace_dir(name) {
                continue;
            }
            collect_untracked_dir_files(repo_root, &p, out);
        } else if sm.is_file()
            && let Ok(rel) = p.strip_prefix(repo_root)
        {
            let rel_s = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !is_ignored_workspace_rel_path(&rel_s) {
                out.push(rel_s);
            }
        }
    }
}

fn print_diff_oracle_report(
    kind_label: &str,
    rep: &ArchiveDiffReport,
    as_json: bool,
) -> Result<()> {
    let failure = (!rep.equivalent).then(|| {
        format!(
            "xcloom verify {kind_label} detected {} mismatch(es)",
            rep.mismatches.len()
        )
    });
    if as_json {
        crate::output::emit_json_report(rep, failure.as_deref().map(|m| ("not_equivalent", m)))?;
    } else {
        let verdict = |ok: bool| if ok { "EQUIVALENT" } else { "DIFFERENT" };
        let tag = if rep.equivalent {
            "EQUIVALENT"
        } else {
            "MISMATCH"
        };
        println!(
            "xcloom verify {kind_label} [{tag}]: structure {}, content {} ({} mismatch(es))",
            verdict(rep.structurally_equivalent),
            verdict(rep.content_equivalent),
            rep.mismatches.len()
        );
        for m in &rep.mismatches {
            println!("  [{}] {}: {}", m.category, m.path, m.detail);
        }
        // Every difference that was normalized away, grouped by rule.
        let mut by_kind: std::collections::BTreeMap<&str, Vec<&xcloom_pack::NormalizedDifference>> =
            std::collections::BTreeMap::new();
        for n in &rep.normalized {
            by_kind.entry(n.kind.as_str()).or_default().push(n);
        }
        if by_kind.is_empty() {
            println!("  normalized: none (no difference was ignored)");
        } else {
            println!("  normalized (present but ignored by rule; full list in --json):");
            for (kind, items) in &by_kind {
                let rule = xcloom_pack::NORMALIZATION_RULES
                    .iter()
                    .find(|(id, _)| id == kind)
                    .map(|(_, r)| *r)
                    .unwrap_or("");
                println!("    {kind} x{}: {rule}", items.len());
                for n in items.iter().take(20) {
                    println!("      {}: {}", n.path, n.detail);
                }
                if items.len() > 20 {
                    println!("      ... {} more", items.len() - 20);
                }
            }
        }
    }
    match failure {
        Some(msg) => Err(crate::output::CliError::err("not_equivalent", msg)),
        None => Ok(()),
    }
}

pub async fn run_verify_sub(sub: VerifySub, out: crate::output::Output) -> Result<()> {
    match sub {
        VerifySub::DiffArchive {
            lhs,
            rhs,
            ignore_plist_keys,
            no_codesign,
            verify_codesign,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let opts = ArchiveDiffOptions {
                ignore_plist_keys,
                verify_codesign: if no_codesign {
                    false
                } else {
                    verify_codesign || !no_codesign
                },
                self_diff_baseline: None,
            };
            let rep = diff_xcarchives(&lhs, &rhs, &opts)?;
            print_diff_oracle_report("diff-archive", &rep, as_json)
        }
        VerifySub::DiffIpa {
            lhs,
            rhs,
            ignore_plist_keys,
            no_codesign,
            verify_codesign,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let opts = ArchiveDiffOptions {
                ignore_plist_keys,
                verify_codesign: if no_codesign {
                    false
                } else {
                    verify_codesign || !no_codesign
                },
                self_diff_baseline: None,
            };
            let rep = diff_ipas(&lhs, &rhs, &opts)?;
            print_diff_oracle_report("diff-ipa", &rep, as_json)
        }
        VerifySub::Checklist {
            repo,
            base,
            allow_local_rules,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let effective_allow_local = allow_local_rules || env_truthy("XCLOOM_ALLOW_RULE_EDIT");
            let rep = evaluate_checklist(&repo, &base, effective_allow_local)?;
            if as_json {
                let failure = (!rep.passed).then(|| {
                    format!(
                        "xcloom verify checklist detected {} test-gaming/governance violation(s)",
                        rep.gaming_findings.len()
                    )
                });
                crate::output::emit_json_report(
                    &rep,
                    failure.as_deref().map(|m| ("runtime_error", m)),
                )?;
            } else {
                let tag = if rep.passed { "PASS" } else { "BLOCKED" };
                println!(
                    "xcloom verify checklist [{tag}] (base={}, source={}, triggered={} item(s)):",
                    rep.base, rep.rules_source, rep.triggered_count
                );
                for w in &rep.warnings {
                    println!("  [WARN] {w}");
                }
                for item in &rep.triggered_items {
                    println!(
                        "  [{}] {} (test_filter=`{}`)\n    hint: {}",
                        item.id, item.title, item.test_filter, item.check_hint
                    );
                }
                for gf in &rep.gaming_findings {
                    println!("  [GAMING:{}] {}: {}", gf.kind, gf.file, gf.detail);
                }
            }
            if !rep.passed {
                bail!(
                    "xcloom verify checklist detected {} test-gaming/governance violation(s)",
                    rep.gaming_findings.len()
                );
            }
            Ok(())
        }
        VerifySub::Pr(args) => Box::pin(crate::verify_pr::run_verify_pr_cmd(*args, out)).await,
        VerifySub::Parity(args) => {
            Box::pin(crate::verify_parity::run_verify_parity_cmd(*args, out)).await
        }
        VerifySub::BundleInvariants {
            path,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let rep = xcloom_pack::check_bundle_invariants(&path)?;
            let failure = (!rep.ok).then(|| {
                format!(
                    "xcloom verify bundle-invariants detected {} violation(s): {}",
                    rep.violations.len(),
                    rep.summary_line()
                )
            });
            if as_json {
                crate::output::emit_json_report(
                    &rep,
                    failure.as_deref().map(|m| ("bundle_invariant_failed", m)),
                )?;
            } else {
                let tag = if rep.ok { "PASS" } else { "FAIL" };
                println!(
                    "xcloom verify bundle-invariants [{tag}]: {} bundle(s) checked, {} violation(s)",
                    rep.bundles_checked,
                    rep.violations.len()
                );
                for v in &rep.violations {
                    println!("  [{}] {}: {}", v.rule_id, v.bundle, v.detail);
                }
            }
            match failure {
                Some(msg) => Err(crate::output::CliError::err("bundle_invariant_failed", msg)),
                None => Ok(()),
            }
        }
    }
}

pub fn run_mcp_verify(args_obj: &Value) -> Result<String> {
    let action = args_obj["action"].as_str().unwrap_or("checklist");
    let ignore_plist_keys: Vec<String> = args_obj["ignore_plist_keys"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let verify_codesign = if let Some(no_cs) = args_obj["no_codesign"].as_bool() {
        !no_cs
    } else {
        args_obj["verify_codesign"].as_bool().unwrap_or(true)
    };

    match action {
        "diff_archive" | "diff-archive" => {
            let lhs = args_obj["lhs"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("xcloom_verify diff_archive requires `lhs`"))?;
            let rhs = args_obj["rhs"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("xcloom_verify diff_archive requires `rhs`"))?;
            let rep = diff_xcarchives(
                Path::new(lhs),
                Path::new(rhs),
                &ArchiveDiffOptions {
                    ignore_plist_keys,
                    verify_codesign,
                    self_diff_baseline: None,
                },
            )?;
            let failure = (!rep.equivalent).then(|| {
                format!(
                    "xcloom_verify diff_archive found {} mismatch(es)",
                    rep.mismatches.len()
                )
            });
            mcp_report_text(&rep, failure.as_deref().map(|m| ("not_equivalent", m)))
        }
        "diff_ipa" | "diff-ipa" => {
            let lhs = args_obj["lhs"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("xcloom_verify diff_ipa requires `lhs`"))?;
            let rhs = args_obj["rhs"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("xcloom_verify diff_ipa requires `rhs`"))?;
            let rep = diff_ipas(
                Path::new(lhs),
                Path::new(rhs),
                &ArchiveDiffOptions {
                    ignore_plist_keys,
                    verify_codesign,
                    self_diff_baseline: None,
                },
            )?;
            let failure = (!rep.equivalent).then(|| {
                format!(
                    "xcloom_verify diff_ipa found {} mismatch(es)",
                    rep.mismatches.len()
                )
            });
            mcp_report_text(&rep, failure.as_deref().map(|m| ("not_equivalent", m)))
        }
        "checklist" => {
            let repo = PathBuf::from(args_obj["repo_dir"].as_str().unwrap_or("."));
            let base = args_obj["base"].as_str().unwrap_or("HEAD");
            let allow_local = args_obj["allow_local_rules"].as_bool().unwrap_or(false)
                || env_truthy("XCLOOM_ALLOW_RULE_EDIT");
            let rep = evaluate_checklist(&repo, base, allow_local)?;
            let failure = (!rep.passed).then(|| {
                format!(
                    "xcloom_verify checklist blocked ({} violation(s))",
                    rep.gaming_findings.len()
                )
            });
            mcp_report_text(&rep, failure.as_deref().map(|m| ("runtime_error", m)))
        }
        other => bail!(
            "unknown xcloom_verify action '{other}' (expected diff_archive | diff_ipa | checklist | pr)"
        ),
    }
}

/// An MCP result document: the report with the top-level `ok` and, on failure, the shared
/// `error` object, so the MCP server reports it the same way as every other tool.
pub(crate) fn mcp_report_text<T: serde::Serialize>(
    rep: &T,
    failure: Option<(&str, &str)>,
) -> Result<String> {
    Ok(serde_json::to_string_pretty(
        &crate::output::json_status_document(serde_json::to_value(rep)?, failure),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_checklist_repo(dir: &Path) {
        fs::create_dir_all(dir.join("architecture")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("architecture/reliability-checklist.json"),
            "{\"version\":1,\"items\":[]}\n",
        )
        .unwrap();
        fs::write(dir.join("REVIEW.md"), "# Review\n").unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn keep_me() {}\n}\n",
        )
        .unwrap();

        assert!(Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
            .status()
            .unwrap()
            .success());
        for gargs in [
            &["-c", "core.fsync=none", "add", "."][..],
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "-c",
                "core.fsync=none",
                "-c",
                "gc.auto=0",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        ] {
            assert!(Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(gargs)
                .status()
                .unwrap()
                .success());
        }
    }

    #[test]
    fn checklist_fails_closed_when_base_ref_cannot_be_resolved() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_checklist_repo(&repo);

        // Delete a test and tamper with REVIEW.md — previously a bad --base ref returned passed=true.
        fs::write(repo.join("REVIEW.md"), "# Weakened\n").unwrap();
        fs::write(repo.join("src/lib.rs"), "// deleted test\n").unwrap();

        for bad_base in [
            "origin/nonexistent-branch",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "--all",
            "",
        ] {
            let err = evaluate_checklist(&repo, bad_base, false).unwrap_err();
            assert_eq!(
                crate::output::error_code(&err),
                "invalid_base_ref",
                "expected invalid_base_ref for base '{bad_base}', got {err:#}"
            );
            // Even with allow_local_rules=true, an unresolvable --base MUST fail closed.
            let err_local = evaluate_checklist(&repo, bad_base, true).unwrap_err();
            assert_eq!(crate::output::error_code(&err_local), "invalid_base_ref");
        }

        // Non-git directory MUST fail closed too.
        let non_git = td.path().join("not-a-git-repo");
        fs::create_dir_all(non_git.join("architecture")).unwrap();
        fs::write(
            non_git.join("architecture/reliability-checklist.json"),
            "{\"version\":1,\"items\":[]}\n",
        )
        .unwrap();
        let non_git_err = evaluate_checklist(&non_git, "HEAD", false).unwrap_err();
        assert_eq!(crate::output::error_code(&non_git_err), "invalid_base_ref");

        // Resolvable base still catches the deleted test and governance tamper with ok=false, passed=false.
        let blocked = evaluate_checklist(&repo, "main", false).unwrap();
        assert!(!blocked.passed);
        assert!(!blocked.ok);
        assert!(blocked
            .gaming_findings
            .iter()
            .any(|g| g.kind == "net_test_deletion"));
        assert!(blocked
            .gaming_findings
            .iter()
            .any(|g| g.kind == "governance_tamper"));
    }
}
