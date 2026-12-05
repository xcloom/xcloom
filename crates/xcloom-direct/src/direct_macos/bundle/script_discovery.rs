//! Discovery of repo scripts invoked by shell script phases and memoizability checks.

use anyhow::Result;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn resolve_script_ref_under_root(raw: &str, target_src_root: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return None;
    }
    let rel = [
        "\"${SRCROOT}\"/",
        "\"$SRCROOT\"/",
        "${SRCROOT}/",
        "$SRCROOT/",
        "\"${PROJECT_DIR}\"/",
        "\"$PROJECT_DIR\"/",
        "${PROJECT_DIR}/",
        "$PROJECT_DIR/",
        "\"${SOURCE_ROOT}\"/",
        "\"$SOURCE_ROOT\"/",
        "${SOURCE_ROOT}/",
        "$SOURCE_ROOT/",
    ]
    .iter()
    .find_map(|pfx| trimmed.strip_prefix(pfx))
    .unwrap_or(trimmed);
    let rel = rel.trim_matches(|c| c == '"' || c == '\'');
    if rel.is_empty() || rel.contains('$') || rel.contains('`') {
        return None;
    }
    let cand = if Path::new(rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        target_src_root.join(rel)
    };
    let canon_root =
        fs::canonicalize(target_src_root).unwrap_or_else(|_| target_src_root.to_path_buf());
    let canon_cand = fs::canonicalize(&cand).ok()?;
    if !canon_cand.is_file() || !canon_cand.starts_with(&canon_root) {
        return None;
    }
    Some(canon_cand)
}

fn split_shell_simple_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = segment.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None => match c {
                '"' | '\'' => quote = Some(c),
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        words.push(std::mem::take(&mut cur));
                    }
                }
                '#' if cur.is_empty() => break,
                _ => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn path_looks_like_script_file(p: &Path) -> bool {
    p.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "sh" | "bash" | "zsh" | "py" | "rb" | "pl" | "js" | "mjs" | "ts" | "swift" | "command"
        )
    })
}

/// Recursively discover in-repo helper scripts invoked by `shell_script` (up to depth 4).
/// Fails closed (`Err(())`) on any unresolvable relative, sourced, interpreter-invoked, or dynamic
/// helper script reference (`./...`, `../...`, `source ...`, `. ...`, `$SRCROOT/$DYNAMIC`, etc.).
pub(in crate::direct_macos) fn discover_invoked_repo_scripts(
    shell_script: &str,
    target_src_root: &Path,
) -> Result<Vec<PathBuf>, ()> {
    fn walk(
        text: &str,
        target_src_root: &Path,
        depth: usize,
        visited: &mut BTreeSet<PathBuf>,
        out: &mut Vec<PathBuf>,
    ) -> Result<(), ()> {
        if depth > 4 {
            return Err(());
        }
        let mut discovered_here: Vec<PathBuf> = Vec::new();
        // 1. Inspect explicit `$SRCROOT/...` / `$PROJECT_DIR/...` / `$SOURCE_ROOT/...` references.
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            for prefix in [
                "\"${SRCROOT}\"/",
                "\"$SRCROOT\"/",
                "${SRCROOT}/",
                "$SRCROOT/",
                "\"${PROJECT_DIR}\"/",
                "\"$PROJECT_DIR\"/",
                "${PROJECT_DIR}/",
                "$PROJECT_DIR/",
                "\"${SOURCE_ROOT}\"/",
                "\"$SOURCE_ROOT\"/",
                "${SOURCE_ROOT}/",
                "$SOURCE_ROOT/",
            ] {
                let mut rest = trimmed;
                while let Some(idx) = rest.find(prefix) {
                    let after = &rest[idx + prefix.len()..];
                    let end = after
                        .find(|c: char| {
                            matches!(
                                c,
                                '"' | '\'' | ' ' | '\t' | '\n' | '\r' | ';' | ')' | '|' | '&'
                            )
                        })
                        .unwrap_or(after.len());
                    let rel = &after[..end];
                    if !rel.is_empty() {
                        if rel.contains('$') || rel.contains('`') {
                            return Err(());
                        }
                        let candidate = target_src_root.join(rel);
                        if candidate.is_file() {
                            let canon = fs::canonicalize(&candidate).unwrap_or(candidate);
                            discovered_here.push(canon);
                        } else if path_looks_like_script_file(&candidate) {
                            return Err(());
                        }
                    }
                    rest = &after[end..];
                }
            }
            // 2. Inspect command-level relative (`./...`, `../...`), `source`/`.`, and interpreter
            //    script invocations so uninspected helper scripts fail closed.
            for seg in trimmed.split([';', '|', '&']) {
                let words = split_shell_simple_words(seg);
                let mut wi = 0usize;
                while wi < words.len() {
                    let w = words[wi].as_str();
                    if matches!(
                        w,
                        "if" | "then"
                            | "elif"
                            | "else"
                            | "do"
                            | "while"
                            | "until"
                            | "!"
                            | "{"
                            | "("
                            | "env"
                            | "exec"
                            | "time"
                    ) || (w.contains('=') && !w.starts_with('-') && !w.starts_with('.'))
                    {
                        wi += 1;
                        continue;
                    }
                    break;
                }
                if wi >= words.len() {
                    continue;
                }
                let cmd = words[wi].as_str();
                if cmd == "source" || cmd == "." {
                    let arg = words.get(wi + 1).ok_or(())?;
                    let resolved = resolve_script_ref_under_root(arg, target_src_root).ok_or(())?;
                    discovered_here.push(resolved);
                } else if cmd.starts_with("./") || cmd.starts_with("../") {
                    let resolved = resolve_script_ref_under_root(cmd, target_src_root).ok_or(())?;
                    discovered_here.push(resolved);
                } else {
                    let base = Path::new(cmd)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(cmd);
                    if matches!(
                        base,
                        "sh" | "bash"
                            | "zsh"
                            | "dash"
                            | "ksh"
                            | "python"
                            | "python3"
                            | "ruby"
                            | "perl"
                            | "node"
                            | "swift"
                    ) {
                        let mut ai = wi + 1;
                        let mut inline_code = false;
                        while ai < words.len() {
                            let a = words[ai].as_str();
                            if matches!(a, "-c" | "-e") {
                                inline_code = true;
                                break;
                            }
                            if a == "-o" || a == "-I" {
                                ai += 2;
                                continue;
                            }
                            if a == "-m" {
                                return Err(());
                            }
                            if a.starts_with('-') {
                                ai += 1;
                                continue;
                            }
                            break;
                        }
                        if !inline_code && let Some(script_arg) = words.get(ai) {
                            let resolved =
                                resolve_script_ref_under_root(script_arg, target_src_root)
                                    .ok_or(())?;
                            discovered_here.push(resolved);
                        }
                    }
                }
            }
        }
        for p in discovered_here {
            if visited.insert(p.clone()) {
                out.push(p.clone());
                if let Ok(content) = fs::read_to_string(&p) {
                    walk(&content, target_src_root, depth + 1, visited, out)?;
                } else if path_looks_like_script_file(&p) {
                    return Err(());
                }
            }
        }
        Ok(())
    }
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    walk(shell_script, target_src_root, 0, &mut visited, &mut out)?;
    Ok(out)
}

/// Fail-closed check rejecting scripts (or recursively discovered repo helper scripts) that appear
/// to depend on wall-clock time, randomness, network I/O, nested `xcodebuild` invocations, or
/// unresolvable external/relative script calls.
pub(in crate::direct_macos) fn script_text_is_memoizable(
    shell_script: &str,
    target_src_root: &Path,
) -> bool {
    const FORBIDDEN_TOKENS: &[&str] = &[
        "date",
        "datetime",
        "random",
        "strftime",
        "uuidgen",
        "RANDOM",
        "urandom",
        "NSDate",
        "CFAbsoluteTime",
        "CFAbsoluteTimeGetCurrent",
        "timeIntervalSince1970",
        "curl",
        "wget",
        "osascript",
        "xcodebuild",
        "nc",
        "ssh",
    ];
    let has_forbidden = |text: &str| -> bool {
        if text.contains("Date(")
            || text.contains("Date.now")
            || text.contains("time.time")
            || text.contains("uuid.uuid4")
            || text.contains("Time.now")
        {
            return true;
        }
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|tok| FORBIDDEN_TOKENS.contains(&tok))
    };
    if has_forbidden(shell_script) {
        return false;
    }
    let Ok(helpers) = discover_invoked_repo_scripts(shell_script, target_src_root) else {
        return false;
    };
    for helper in helpers {
        let Ok(content) = fs::read_to_string(&helper) else {
            if path_looks_like_script_file(&helper) {
                return false;
            }
            continue;
        };
        if has_forbidden(&content) {
            return false;
        }
    }
    true
}
