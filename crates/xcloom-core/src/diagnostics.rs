use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerDiagnostic {
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// Compiler diagnostic enriched with bounded surrounding source lines (`+/- context_lines`) and
/// extracted Swift / Clang Fix-It suggestions for compact MCP agent responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichedDiagnostic {
    #[serde(flatten)]
    pub diagnostic: CompilerDiagnostic,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_context: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fix_its: Vec<String>,
}

fn parse_file_loc_diagnostic(
    raw_line: &str,
) -> Option<(String, u32, Option<u32>, &'static str, String)> {
    for (marker, sev) in [
        (": fatal error: ", "error"),
        (": error: ", "error"),
        (": warning: ", "warning"),
    ] {
        if let Some((prefix, msg)) = raw_line.split_once(marker) {
            let mut rparts = prefix.rsplitn(3, ':');
            let p1 = rparts.next()?.trim();
            let p2 = rparts.next()?.trim();
            if let Some(file_part) = rparts.next()
                && let (Ok(col), Ok(ln)) = (p1.parse::<u32>(), p2.parse::<u32>())
            {
                let f = file_part.trim();
                if !f.is_empty() {
                    return Some((f.to_string(), ln, Some(col), sev, msg.trim().to_string()));
                }
            }
            if let Ok(ln) = p1.parse::<u32>()
                && !p2.is_empty()
            {
                return Some((p2.to_string(), ln, None, sev, msg.trim().to_string()));
            }
        }
    }
    None
}

/// A diagnostic raised inside a macro expansion names the expansion buffer instead of a source
/// file: `macro expansion #expect:1:37` (Swift style) or a temporary `@__swiftmacro_...swift`
/// (LLVM style). The source location the macro was used at follows within a few lines, as
/// `` `- File.swift:9:43: note: expanded code originates here`` or
/// `File.swift:9:9: note: in expansion of macro 'expect' here`.
fn macro_expansion_origin(file: &str, following: &[&str]) -> Option<(String, u32, Option<u32>)> {
    if !file.starts_with("macro expansion ") && !file.contains("@__swiftmacro_") {
        return None;
    }
    following.iter().take(8).find_map(|raw| {
        let t = raw.trim_start().trim_start_matches("`- ").trim_start();
        let (loc, rest) = t.split_once(": note: ")?;
        if !(rest.starts_with("expanded code originates here")
            || rest.starts_with("in expansion of macro"))
        {
            return None;
        }
        let mut parts = loc.rsplitn(3, ':');
        let col = parts.next()?.trim().parse::<u32>().ok()?;
        let line = parts.next()?.trim().parse::<u32>().ok()?;
        let f = parts.next()?.trim();
        (!f.is_empty() && !f.starts_with("macro expansion "))
            .then(|| (f.to_string(), line, Some(col)))
    })
}

fn is_command_failed_nonzero_line(trimmed: &str) -> bool {
    const PREFIX: &str = "Command ";
    const SUFFIX: &str = " failed with a nonzero exit code";
    trimmed.starts_with(PREFIX)
        && trimmed.ends_with(SUFFIX)
        && trimmed.len() > PREFIX.len() + SUFFIX.len()
        && !trimmed[PREFIX.len()..trimmed.len() - SUFFIX.len()]
            .trim()
            .is_empty()
}

fn is_xcodebuild_phase_header(trimmed: &str) -> bool {
    trimmed.starts_with("PhaseScriptExecution ")
        || trimmed.starts_with("CompileSwift ")
        || trimmed.starts_with("SwiftCompile ")
        || trimmed.starts_with("CompileC ")
        || trimmed.starts_with("Ld ")
        || trimmed.starts_with("CodeSign ")
        || trimmed.starts_with("CompileAssetCatalog ")
        || trimmed.starts_with("ProcessXCFramework ")
        || trimmed.starts_with("MergeSwiftModule ")
        || trimmed.starts_with("WriteAuxiliaryFile ")
        || trimmed.starts_with("CreateBuildDirectory ")
        || trimmed.starts_with("MkDir ")
        || trimmed.starts_with("CpResource ")
        || trimmed.starts_with("ProcessInfoPlistFile ")
        || trimmed.starts_with("CopySwiftLibs ")
        || trimmed.starts_with("=== ")
        || trimmed.starts_with("** BUILD ")
}

fn is_xcodebuild_shell_boilerplate(trimmed: &str) -> bool {
    trimmed.starts_with("export ")
        || trimmed.starts_with("cd ")
        || trimmed.starts_with("/bin/sh ")
        || trimmed.starts_with("/bin/bash ")
        || trimmed.starts_with("/bin/zsh ")
        || trimmed.starts_with("note:")
        || trimmed.contains(": note: ")
        || trimmed.starts_with("warning: ")
        || trimmed.contains(": warning: ")
}

/// Walk backwards from a `Command <Phase> failed with a nonzero exit code` line to capture the
/// closest preceding non-empty shell/tool error line (plus up to 2 earlier context lines when
/// multi-line tool output precedes it).
fn extract_preceding_command_error(
    lines: &[&str],
    cmd_idx: usize,
) -> (Option<String>, Option<String>) {
    let mut collected_rev: Vec<String> = Vec::new();
    let lower_bound = cmd_idx.saturating_sub(16);
    let mut k = cmd_idx;
    while k > lower_bound {
        k -= 1;
        let t = lines[k].trim();
        if t.is_empty() {
            if !collected_rev.is_empty() {
                break;
            }
            continue;
        }
        if is_xcodebuild_phase_header(t) || is_command_failed_nonzero_line(t) {
            break;
        }
        if is_xcodebuild_shell_boilerplate(t) {
            if !collected_rev.is_empty() {
                break;
            }
            continue;
        }
        if parse_file_loc_diagnostic(t).is_some() {
            // File-level diagnostics are already emitted separately; do not attach a warning or
            // unrelated file diagnostic as shell context.
            if !collected_rev.is_empty() {
                break;
            }
            continue;
        }
        collected_rev.push(t.to_string());
        if collected_rev.len() >= 3 {
            break;
        }
    }
    if collected_rev.is_empty() {
        return (None, None);
    }
    let primary = collected_rev[0].clone();
    let snippet = if collected_rev.len() > 1 {
        collected_rev.reverse();
        Some(collected_rev.join("\n"))
    } else {
        None
    };
    (Some(primary), snippet)
}

/// Up to 5 indented, non-empty lines starting at `start` that continue a diagnostic whose message
/// ends with a colon. Stops at the first unindented or blank line or at another diagnostic.
fn indented_continuation(lines: &[&str], start: usize) -> Vec<String> {
    lines
        .iter()
        .skip(start)
        .take(5)
        .take_while(|l| {
            let t = l.trim();
            l.starts_with([' ', '\t'])
                && !t.is_empty()
                && !t.starts_with("error: ")
                && parse_file_loc_diagnostic(t).is_none()
        })
        .map(|l| l.trim().to_string())
        .collect()
}

/// Extract structured `swiftc` / `clang` / `ld` / `xcodebuild` diagnostics (with trailing source caret snippets)
/// from raw `xcodebuild` output, relativizing file paths when `repo_root` is provided.
///
/// Scans the full log collecting errors and warnings separately so early deprecation warnings
/// never truncate later compiler or build-phase errors. Emits all errors first, followed by
/// warnings up to `max_items` total.
pub fn parse_xcode_diagnostics(
    log_txt: &str,
    repo_root: Option<&Path>,
    max_items: usize,
) -> Vec<CompilerDiagnostic> {
    if max_items == 0 {
        return Vec::new();
    }
    let lines: Vec<&str> = log_txt.lines().collect();
    let mut errors: Vec<CompilerDiagnostic> = Vec::new();
    let mut warnings: Vec<CompilerDiagnostic> = Vec::new();
    let mut seen = HashSet::new();
    let repo_prefix = repo_root.map(|r| {
        let mut s = r.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        s
    });

    let mut i = 0usize;
    while i < lines.len() && errors.len() < max_items {
        let cur = lines[i].trim_end();
        if let Some((mut file, mut line_no, mut col_no, sev, msg)) =
            parse_file_loc_diagnostic(cur.trim_start())
        {
            if let Some((f, l, c)) = macro_expansion_origin(&file, &lines[i + 1..]) {
                (file, line_no, col_no) = (f, l, c);
            }
            let is_err = sev == "error";
            if !is_err && warnings.len() >= max_items {
                i += 1;
                continue;
            }
            if let Some(ref rp) = repo_prefix
                && let Some(rel) = file.strip_prefix(rp.as_str())
            {
                file = rel.to_string();
            }
            if let Some(rel) = file.strip_prefix("/^repo/") {
                file = rel.to_string();
            }

            let mut snippet_lines = Vec::new();
            let mut j = i + 1;
            while j < lines.len() && snippet_lines.len() < 3 {
                let nxt = lines[j];
                let t = nxt.trim_start();
                if parse_file_loc_diagnostic(t).is_some()
                    || t.starts_with("CompileSwift ")
                    || t.starts_with("SwiftCompile ")
                    || t.starts_with("CompileC ")
                    || t.starts_with("** BUILD ")
                    || t.starts_with("note:")
                    || t.contains(": note: ")
                {
                    break;
                }
                if nxt.starts_with(' ')
                    || nxt.contains('|')
                    || t.starts_with('^')
                    || t.starts_with('~')
                {
                    snippet_lines.push(nxt.trim_end().to_string());
                    j += 1;
                } else {
                    break;
                }
            }

            let key = format!("{sev}:{file}:{line_no}:{}:{msg}", col_no.unwrap_or(0));
            if seen.insert(key) {
                let diag = CompilerDiagnostic {
                    severity: sev.to_string(),
                    file: Some(file),
                    line: Some(line_no),
                    column: col_no,
                    message: msg,
                    snippet: if snippet_lines.is_empty() {
                        None
                    } else {
                        Some(snippet_lines.join("\n"))
                    },
                };
                if is_err {
                    errors.push(diag);
                } else {
                    warnings.push(diag);
                }
            }
            i = j;
            continue;
        }

        let trimmed = cur.trim();
        let mut matched_prefix = false;
        for prefix in [
            "error: ",
            "xcodebuild: error: ",
            "ld: error: ",
            "clang: error: ",
        ] {
            if let Some(msg) = trimmed.strip_prefix(prefix) {
                matched_prefix = true;
                let mut clean = msg.trim().to_string();
                if clean.ends_with(':') {
                    // `xcodebuild: error: Could not resolve package dependencies:` puts the reason
                    // on the indented lines that follow; a message ending in a colon has none.
                    let detail = indented_continuation(&lines, i + 1);
                    if !detail.is_empty() {
                        clean = format!("{clean} {}", detail.join("; "));
                        i += detail.len();
                    }
                }
                let key = format!("error::::{clean}");
                if !clean.is_empty() && seen.insert(key) {
                    errors.push(CompilerDiagnostic {
                        severity: "error".into(),
                        file: None,
                        line: None,
                        column: None,
                        message: clean,
                        snippet: None,
                    });
                }
                break;
            }
        }
        if !matched_prefix && is_command_failed_nonzero_line(trimmed) {
            let (preceding_line, snippet) = extract_preceding_command_error(&lines, i);
            let message = match preceding_line {
                Some(ref detail) => format!("{trimmed}: {detail}"),
                None => trimmed.to_string(),
            };
            let key = format!("error::::{message}");
            if seen.insert(key) {
                errors.push(CompilerDiagnostic {
                    severity: "error".into(),
                    file: None,
                    line: None,
                    column: None,
                    message,
                    snippet,
                });
            }
        }
        i += 1;
    }

    // Emit all errors first, then warnings up to `max_items` total.
    let mut out = errors;
    if out.len() < max_items {
        let remaining = max_items - out.len();
        out.extend(warnings.into_iter().take(remaining));
    }
    out
}

pub fn format_diagnostics_human(diags: &[CompilerDiagnostic], max_errors: usize) -> String {
    let mut parts = Vec::new();
    for d in diags
        .iter()
        .filter(|d| d.severity == "error")
        .take(max_errors)
    {
        let loc = match (&d.file, d.line, d.column) {
            (Some(f), Some(l), Some(c)) => format!("{f}:{l}:{c}: "),
            (Some(f), Some(l), None) => format!("{f}:{l}: "),
            (Some(f), None, _) => format!("{f}: "),
            // No source location: the message stands alone (it may come from xcodebuild,
            // SwiftPM, the direct engine or XCLoom itself).
            _ => String::new(),
        };
        parts.push(format!("  [ERROR] {loc}{}", d.message));
        if let Some(ref snip) = d.snippet {
            for sl in snip.lines() {
                parts.push(format!("    {sl}"));
            }
        }
    }
    parts.join("\n")
}

fn read_confined_source_context(
    diag_file: &str,
    line_no: u32,
    repo_root: Option<&Path>,
    radius: usize,
) -> Option<String> {
    if line_no == 0 {
        return None;
    }
    let raw_path = Path::new(diag_file);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        let root = repo_root?;
        root.join(raw_path)
    };
    let canon = std::fs::canonicalize(&candidate).ok()?;
    if let Some(root) = repo_root {
        let canon_root = std::fs::canonicalize(root).ok()?;
        if !canon.starts_with(&canon_root) {
            return None;
        }
    }
    let meta = std::fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let content = std::fs::read_to_string(&canon).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    let idx = (line_no as usize).saturating_sub(1);
    if idx >= lines.len() {
        return None;
    }
    let start = idx.saturating_sub(radius);
    let end = (idx + radius + 1).min(lines.len());
    let mut out = Vec::with_capacity(end - start);
    for (i, text) in lines.iter().enumerate().take(end).skip(start) {
        let ln = i + 1;
        let marker = if i == idx { '>' } else { ' ' };
        out.push(format!("{marker} {ln:>4} | {text}"));
    }
    Some(out.join("\n"))
}

fn normalize_diag_file_key(file: &str, repo_prefix: Option<&str>) -> String {
    let mut f = file.trim().to_string();
    if let Some(rp) = repo_prefix
        && let Some(rel) = f.strip_prefix(rp)
    {
        f = rel.to_string();
    }
    if let Some(rel) = f.strip_prefix("/^repo/") {
        f = rel.to_string();
    }
    f
}

fn extract_fix_its_by_error(
    raw_log: &str,
    repo_root: Option<&Path>,
) -> std::collections::HashMap<(String, u32), Vec<String>> {
    let repo_prefix = repo_root.map(|r| {
        let mut s = r.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        s
    });
    let mut map: std::collections::HashMap<(String, u32), Vec<String>> =
        std::collections::HashMap::new();
    let lines: Vec<&str> = raw_log.lines().collect();
    let mut active_err: Option<(String, u32)> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if let Some((file, ln, _, sev, _)) = parse_file_loc_diagnostic(trimmed) {
            if sev == "error" {
                active_err = Some((normalize_diag_file_key(&file, repo_prefix.as_deref()), ln));
            } else {
                active_err = None;
            }
            continue;
        }
        let Some(ref key) = active_err else {
            continue;
        };
        if is_xcodebuild_phase_header(trimmed) || trimmed.starts_with("** BUILD ") {
            active_err = None;
            continue;
        }
        if let Some((_, note_msg)) = trimmed.split_once(": note: ") {
            let note_clean = note_msg.trim();
            if note_clean.contains("did you mean")
                || note_clean.contains("replace ")
                || note_clean.contains("insert ")
                || note_clean.contains("add ")
                || note_clean.contains("change ")
                || note_clean.contains("fix-it")
                || note_clean.contains("use '")
            {
                let entry = map.entry(key.clone()).or_default();
                let item = note_clean.to_string();
                if entry.len() < 4 && !entry.contains(&item) {
                    entry.push(item);
                }
            }
        } else if trimmed.starts_with("fix-it:") {
            let entry = map.entry(key.clone()).or_default();
            let item = trimmed.to_string();
            if entry.len() < 4 && !entry.contains(&item) {
                entry.push(item);
            }
        } else if idx > 0
            && (lines[idx - 1].trim_start().starts_with('^')
                || lines[idx - 1].trim_start().starts_with('~'))
            && !trimmed.is_empty()
            && !trimmed.starts_with('^')
            && !trimmed.starts_with('~')
            && raw_line.starts_with("    ")
        {
            let entry = map.entry(key.clone()).or_default();
            let item = format!("fix-it suggestion: {trimmed}");
            if entry.len() < 4 && !entry.contains(&item) {
                entry.push(item);
            }
        }
    }
    map
}

/// Enrich structured compiler diagnostics with bounded surrounding source lines (`+/- context_lines`)
/// read safely from within `repo_root`, plus Swift/Clang Fix-It suggestions extracted from `raw_log`.
pub fn enrich_diagnostics_with_context_and_fix_its(
    diags: &[CompilerDiagnostic],
    raw_log: Option<&str>,
    repo_root: Option<&Path>,
    context_lines: usize,
) -> Vec<EnrichedDiagnostic> {
    let fix_it_map = raw_log
        .map(|log| extract_fix_its_by_error(log, repo_root))
        .unwrap_or_default();
    let repo_prefix = repo_root.map(|r| {
        let mut s = r.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        s
    });

    diags
        .iter()
        .map(|d| {
            let source_context = match (d.file.as_deref(), d.line) {
                (Some(f), Some(ln)) => {
                    read_confined_source_context(f, ln, repo_root, context_lines)
                }
                _ => None,
            };
            let fix_its = match (d.file.as_deref(), d.line) {
                (Some(f), Some(ln)) => {
                    let norm_f = normalize_diag_file_key(f, repo_prefix.as_deref());
                    fix_it_map.get(&(norm_f, ln)).cloned().unwrap_or_default()
                }
                _ => Vec::new(),
            };
            EnrichedDiagnostic {
                diagnostic: d.clone(),
                source_context,
                fix_its,
            }
        })
        .collect()
}

#[cfg(test)]
#[path = "diagnostics_continuation_tests.rs"]
mod continuation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_swift_and_build_system_errors_with_snippets() {
        let raw = "\
CompileSwift normal arm64 /work/App/HomeView.swift
/work/App/HomeView.swift:42:17: error: cannot convert value of type 'Int' to specified type 'String'
    let title: String = 123
                        ^~~
/work/App/HomeView.swift:42:17: error: cannot convert value of type 'Int' to specified type 'String'
error: Multiple commands produce '/work/App/Linkmap.txt'
** BUILD FAILED **
";
        let diags = parse_xcode_diagnostics(raw, Some(Path::new("/work")), 20);
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].file.as_deref(), Some("App/HomeView.swift"));
        assert_eq!(diags[0].line, Some(42));
        assert_eq!(diags[0].column, Some(17));
        assert!(diags[0].snippet.as_deref().unwrap_or("").contains("^~~"));
        assert_eq!(diags[1].file, None);
        assert!(diags[1].message.contains("Multiple commands produce"));
    }

    #[test]
    fn deduplicates_errors_prioritizes_over_warnings_and_strips_cas_repo_prefix() {
        let raw = "\
/^repo/Sources/Main.swift:10:5: warning: initialization of immutable value 'unused' was never used
/^repo/Sources/Main.swift:18:9: error: cannot find 'missingSymbol' in scope
/^repo/Sources/Main.swift:18:9: error: cannot find 'missingSymbol' in scope
ld: error: undefined symbol: _SecItemCopyMatching
";
        let diags = parse_xcode_diagnostics(raw, None, 20);
        assert_eq!(diags.len(), 3);
        assert_eq!(diags[0].severity, "error");
        assert_eq!(diags[0].file.as_deref(), Some("Sources/Main.swift"));
        assert_eq!(diags[1].severity, "error");
        assert!(diags[1].message.contains("undefined symbol"));
        assert_eq!(diags[2].severity, "warning");
    }

    #[test]
    fn format_diagnostics_human_caps_error_count_and_renders_snippets() {
        let diags = vec![
            CompilerDiagnostic {
                severity: "error".into(),
                file: Some("A.swift".into()),
                line: Some(4),
                column: Some(2),
                message: "first failure".into(),
                snippet: Some("  let x = !\n          ^".into()),
            },
            CompilerDiagnostic {
                severity: "error".into(),
                file: None,
                line: None,
                column: None,
                message: "second failure".into(),
                snippet: None,
            },
        ];
        let txt = format_diagnostics_human(&diags, 1);
        assert!(txt.contains("[ERROR] A.swift:4:2: first failure"));
        assert!(txt.contains("let x = !"));
        assert!(!txt.contains("second failure"));
        let both = format_diagnostics_human(&diags, 2);
        assert!(both.contains("\n  [ERROR] second failure"), "{both}");
        assert!(!both.contains("xcodebuild"), "{both}");
    }

    #[test]
    fn sixty_warnings_before_errors_never_truncate_or_hide_errors() {
        let mut lines = Vec::new();
        for idx in 1..=60 {
            lines.push(format!(
                "/work/KsApi/Colors.swift:{idx}:12: warning: 'LegacyColors' is deprecated"
            ));
        }
        lines.push(
            "/work/KsApi/AppEnvironment.swift:120:9: error: cannot find 'Secrets' in scope".into(),
        );
        lines.push("    let key = Secrets.Api.Endpoint.production".into());
        lines.push("              ^~~~~~~".into());
        lines.push(
            "/work/KsApi/AppEnvironment.swift:145:13: error: cannot find 'Secrets' in scope".into(),
        );
        let raw = lines.join("\n");

        let diags = parse_xcode_diagnostics(&raw, Some(Path::new("/work")), 50);
        assert_eq!(diags.len(), 50);
        assert_eq!(diags[0].severity, "error");
        assert_eq!(diags[0].file.as_deref(), Some("KsApi/AppEnvironment.swift"));
        assert_eq!(diags[0].line, Some(120));
        assert!(diags[0].message.contains("cannot find 'Secrets' in scope"));
        assert!(diags[0]
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("^~~~~~~"));
        assert_eq!(diags[1].severity, "error");
        assert_eq!(diags[1].line, Some(145));
        assert!(diags[2..].iter().all(|d| d.severity == "warning"));
        assert_eq!(diags.iter().filter(|d| d.severity == "warning").count(), 48);
    }

    #[test]
    fn parses_phase_script_execution_and_command_failures_with_preceding_shell_error() {
        let raw = "\
/work/Client/View.swift:10:5: warning: unused variable 'x'
PhaseScriptExecution Nimbus\\ FML /DerivedData/Script-1234.sh (in target 'Client' from project 'Client')
    cd /work/firefox-ios
    export CONFIGURATION=Debug
    /bin/sh -c /DerivedData/Script-1234.sh
bash: /work/firefox-ios/bin/nimbus-fml.sh: No such file or directory
Command PhaseScriptExecution failed with a nonzero exit code
Command CompileAssetCatalog failed with a nonzero exit code
** BUILD FAILED **
";
        let diags = parse_xcode_diagnostics(raw, Some(Path::new("/work")), 50);
        assert_eq!(diags.len(), 3);
        assert_eq!(diags[0].severity, "error");
        assert!(diags[0]
            .message
            .contains("Command PhaseScriptExecution failed with a nonzero exit code"));
        assert!(diags[0]
            .message
            .contains("bash: /work/firefox-ios/bin/nimbus-fml.sh: No such file or directory"));
        assert_eq!(diags[1].severity, "error");
        assert_eq!(
            diags[1].message,
            "Command CompileAssetCatalog failed with a nonzero exit code"
        );
        assert_eq!(diags[2].severity, "warning");
    }

    #[test]
    fn enriches_diagnostics_with_confined_source_context_and_swift_fix_its() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let outside = td.path().join("outside.swift");
        std::fs::create_dir_all(repo.join("Sources")).unwrap();
        let src = repo.join("Sources/Order.swift");
        std::fs::write(
            &src,
            "line1\nline2\nlet count = 1\nlet bad = cont + 2\nline5\nline6\nline7\n",
        )
        .unwrap();
        std::fs::write(&outside, "secret outside repo\n").unwrap();

        let log = format!(
            "{}:4:11: error: cannot find 'cont' in scope\n\
             let bad = cont + 2\n\
                       ^~~~\n\
             {}:3:5: note: did you mean 'count'?\n",
            src.display(),
            src.display()
        );
        let parsed = parse_xcode_diagnostics(&log, Some(&repo), 10);
        let enriched =
            enrich_diagnostics_with_context_and_fix_its(&parsed, Some(&log), Some(&repo), 3);
        assert_eq!(enriched.len(), 1);
        let ctx = enriched[0].source_context.as_deref().unwrap();
        assert!(ctx.contains("1 | line1"));
        assert!(ctx.contains(">    4 | let bad = cont + 2"));
        assert!(ctx.contains("7 | line7"));
        assert_eq!(enriched[0].fix_its, vec!["did you mean 'count'?"]);

        // Path traversal outside `repo` must never read external files.
        let escape_diag = CompilerDiagnostic {
            severity: "error".into(),
            file: Some("../outside.swift".into()),
            line: Some(1),
            column: Some(1),
            message: "bad".into(),
            snippet: None,
        };
        let escaped =
            enrich_diagnostics_with_context_and_fix_its(&[escape_diag], None, Some(&repo), 3);
        assert!(escaped[0].source_context.is_none());
    }
}
