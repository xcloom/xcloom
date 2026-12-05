//! Swift Testing declarations read from a project's sources.
//!
//! xcodebuild and XCTest print Swift Testing results by display name (`◇ Test "Adds two
//! numbers" started.`), while `xcodebuild -only-testing:` and the test history need the
//! symbolic id (`Suite/addsTwoNumbers()`). This index maps one to the other from the
//! `@Suite` / `@Test` declarations in the project's `.swift` files.

use std::fs;
use std::path::Path;

/// Directories walked below the repository root at most; the walk stops early past this.
const MAX_WALKED_ENTRIES: usize = 50_000;

/// One `@Test` function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SwiftTestDecl {
    /// Enclosing type names, outermost first (`["Outer", "Inner"]`).
    pub(crate) suite_path: Vec<String>,
    /// Function name with argument labels as Swift Testing names it (`run()`, `run(value:)`).
    pub(crate) function: String,
    /// Display name from `@Test("...")`, if any.
    pub(crate) display: Option<String>,
    /// Source file, relative to the scanned repository root.
    pub(crate) file: String,
    /// Test target that compiles `file`, once [`SwiftTestingIndex::set_file_targets`] knows it.
    pub(crate) target: Option<String>,
}

/// A type that carries `@Suite("...")` with a display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SwiftSuiteDecl {
    pub(crate) path: Vec<String>,
    pub(crate) display: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SwiftTestingIndex {
    pub(crate) tests: Vec<SwiftTestDecl>,
    pub(crate) suites: Vec<SwiftSuiteDecl>,
}

impl SwiftTestingIndex {
    /// Index every `.swift` file below `repo` that mentions `@Test`, skipping build output,
    /// dependency checkouts and VCS folders.
    pub(crate) fn scan_repo(repo: &Path) -> Self {
        let mut index = Self::default();
        let mut stack = vec![repo.to_path_buf()];
        let mut walked = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                walked += 1;
                if walked > MAX_WALKED_ENTRIES {
                    return index;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    if !crate::scanner::is_excluded_component(&name, true)
                        && !name.ends_with(".app")
                        && name != "Pods"
                    {
                        stack.push(entry.path());
                    }
                } else if ft.is_file() && name.ends_with(".swift") {
                    let path = entry.path();
                    if let Ok(text) = fs::read_to_string(&path)
                        && text.contains("@Test")
                    {
                        let rel = path.strip_prefix(repo).unwrap_or(&path);
                        index.add_source(&text, &rel.to_string_lossy());
                    }
                }
            }
        }
        index
    }

    /// Add the declarations of one Swift source file (`file` relative to the repository).
    pub(crate) fn add_source(&mut self, source: &str, file: &str) {
        let first = self.tests.len();
        let tokens = lex(source);
        parse_decls(&tokens, self);
        for t in &mut self.tests[first..] {
            t.file = file.to_string();
        }
    }

    /// Source files that declare tests, relative to the repository.
    pub(crate) fn files(&self) -> Vec<String> {
        let mut files: Vec<String> = self.tests.iter().map(|t| t.file.clone()).collect();
        files.sort();
        files.dedup();
        files
    }

    /// Record which test target compiles each file (`(file, target)` pairs).
    pub(crate) fn set_file_targets(&mut self, owners: &[(String, String)]) {
        for t in &mut self.tests {
            let mut targets = owners.iter().filter(|(f, _)| f == &t.file);
            if let (Some((_, target)), None) = (targets.next(), targets.next()) {
                t.target = Some(target.clone());
            }
        }
    }

    fn suite_display(&self, path: &[String]) -> String {
        self.suites
            .iter()
            .find(|s| s.path == path)
            .map(|s| s.display.clone())
            .unwrap_or_else(|| path.last().cloned().unwrap_or_default())
    }

    /// The symbolic id (`Target/Suite/Nested/function()`) of the test that Swift Testing
    /// printed as `name` inside the suites `suite_stack` (display names or type names,
    /// outermost first). `target` is the test target block the log is inside, if any; else the
    /// target recorded by [`Self::set_file_targets`] is used, else `fallback` (the log's last
    /// target block). `None` when no declaration, or more than one, fits.
    pub(crate) fn symbolic_id(
        &self,
        target: Option<&str>,
        fallback: Option<&str>,
        suite_stack: &[String],
        name: &str,
    ) -> Option<String> {
        let name = name.trim();
        let named: Vec<&SwiftTestDecl> = self
            .tests
            .iter()
            .filter(|t| t.display.as_deref() == Some(name) || t.function == name)
            .filter(|t| match (target, t.target.as_deref()) {
                (Some(shown), Some(known)) => shown == known,
                _ => true,
            })
            .collect();
        let in_suite: Vec<&&SwiftTestDecl> = named
            .iter()
            .filter(|t| {
                t.suite_path.len() == suite_stack.len()
                    && (1..=t.suite_path.len()).all(|i| {
                        let shown = &suite_stack[i - 1];
                        shown == &t.suite_path[i - 1]
                            || shown == &self.suite_display(&t.suite_path[..i])
                    })
            })
            .collect();
        let pick = match (in_suite.as_slice(), named.as_slice()) {
            ([one], _) => *one,
            ([], [one]) => one,
            _ => return None,
        };
        let mut segs: Vec<String> = target
            .map(str::to_string)
            .or_else(|| pick.target.clone())
            .or_else(|| fallback.map(str::to_string))
            .into_iter()
            .collect();
        segs.extend(pick.suite_path.iter().cloned());
        segs.push(pick.function.clone());
        Some(segs.join("/"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    /// A string literal's value; `None` when it uses interpolation.
    Str(Option<String>),
    Punct(char),
}

fn lex(src: &str) -> Vec<Tok> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            let mut depth = 0usize;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == '"' || (c == '#' && matches!(chars.get(i + 1), Some('"' | '#'))) {
            let (tok, next) = lex_string(&chars, i);
            out.push(tok);
            i = next;
        } else if c == '`' {
            let start = i + 1;
            i = start;
            while i < chars.len() && chars[i] != '`' && chars[i] != '\n' {
                i += 1;
            }
            out.push(Tok::Ident(chars[start..i].iter().collect()));
            i += 1;
        } else if c.is_alphanumeric() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(chars[start..i].iter().collect()));
        } else {
            out.push(Tok::Punct(c));
            i += 1;
        }
    }
    out
}

/// Lex a (raw, multi-line) string literal starting at `start`. Returns the token and the
/// index after the closing delimiter.
fn lex_string(chars: &[char], start: usize) -> (Tok, usize) {
    let mut i = start;
    let mut hashes = 0usize;
    while chars.get(i) == Some(&'#') {
        hashes += 1;
        i += 1;
    }
    if chars.get(i) != Some(&'"') {
        return (Tok::Punct('#'), start + 1);
    }
    let multi = chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'"');
    let quotes = if multi { 3 } else { 1 };
    i += quotes;
    let closes_at = |j: usize| {
        (0..quotes).all(|q| chars.get(j + q) == Some(&'"'))
            && (0..hashes).all(|h| chars.get(j + quotes + h) == Some(&'#'))
    };
    let mut value = String::new();
    let mut interpolated = false;
    while i < chars.len() {
        if closes_at(i) {
            let tok = Tok::Str((!interpolated).then_some(value));
            return (tok, i + quotes + hashes);
        }
        let c = chars[i];
        let escape = c == '\\' && (0..hashes).all(|h| chars.get(i + 1 + h) == Some(&'#'));
        if !escape {
            value.push(c);
            i += 1;
            continue;
        }
        i += 1 + hashes;
        match chars.get(i) {
            Some('n') => value.push('\n'),
            Some('t') => value.push('\t'),
            Some('r') => value.push('\r'),
            Some('0') => value.push('\0'),
            Some('(') => interpolated = true,
            Some('u') if chars.get(i + 1) == Some(&'{') => {
                let hex: String = chars[i + 2..].iter().take_while(|c| **c != '}').collect();
                if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    value.push(ch);
                }
                i += 2 + hex.len();
            }
            Some(other) => value.push(*other),
            None => break,
        }
        i += 1;
    }
    (Tok::Str(None), chars.len())
}

const TYPE_KEYWORDS: [&str; 5] = ["struct", "class", "enum", "actor", "extension"];
const NOT_A_NAME: [&str; 6] = ["func", "var", "let", "subscript", "init", "deinit"];

struct Scope {
    /// Type names this scope adds to the suite path (empty for function bodies and the like).
    names: Vec<String>,
}

#[derive(Default)]
struct PendingDecl {
    test: Option<Option<String>>,
    suite_display: Option<String>,
}

fn parse_decls(toks: &[Tok], index: &mut SwiftTestingIndex) {
    let mut scopes: Vec<Scope> = Vec::new();
    let mut pending = PendingDecl::default();
    let mut pending_type: Option<Vec<String>> = None;
    let mut i = 0usize;
    let path_of = |scopes: &[Scope]| -> Vec<String> {
        scopes
            .iter()
            .flat_map(|s| s.names.iter().cloned())
            .collect()
    };
    while i < toks.len() {
        match &toks[i] {
            Tok::Punct('@') => {
                let Some(Tok::Ident(attr)) = toks.get(i + 1) else {
                    i += 1;
                    continue;
                };
                i += 2;
                let display = if toks.get(i) == Some(&Tok::Punct('(')) {
                    let first = match toks.get(i + 1) {
                        Some(Tok::Str(Some(s))) => Some(s.clone()),
                        _ => None,
                    };
                    i = skip_balanced(toks, i);
                    first
                } else {
                    None
                };
                match attr.as_str() {
                    "Test" => pending.test = Some(display),
                    "Suite" => pending.suite_display = display,
                    _ => {}
                }
            }
            Tok::Ident(kw) if TYPE_KEYWORDS.contains(&kw.as_str()) => {
                let mut names = Vec::new();
                let mut j = i + 1;
                while let Some(Tok::Ident(n)) = toks.get(j) {
                    if NOT_A_NAME.contains(&n.as_str()) {
                        break;
                    }
                    names.push(n.clone());
                    if toks.get(j + 1) == Some(&Tok::Punct('.')) {
                        j += 2;
                    } else {
                        j += 1;
                        break;
                    }
                }
                if !names.is_empty() {
                    if let Some(display) = pending.suite_display.take() {
                        let mut path = path_of(&scopes);
                        path.extend(names.iter().cloned());
                        index.suites.push(SwiftSuiteDecl { path, display });
                    }
                    pending = PendingDecl::default();
                    pending_type = Some(names);
                    i = j;
                    continue;
                }
                i += 1;
            }
            Tok::Ident(kw) if kw == "func" => {
                let test = pending.test.take();
                pending = PendingDecl::default();
                let Some(Tok::Ident(name)) = toks.get(i + 1) else {
                    i += 1;
                    continue;
                };
                let mut j = i + 2;
                if toks.get(j) == Some(&Tok::Punct('<')) {
                    j = skip_balanced(toks, j);
                }
                if toks.get(j) != Some(&Tok::Punct('(')) {
                    i = j;
                    continue;
                }
                let end = skip_balanced(toks, j);
                if let Some(display) = test {
                    let labels = argument_labels(&toks[j + 1..end.saturating_sub(1)]);
                    index.tests.push(SwiftTestDecl {
                        suite_path: path_of(&scopes),
                        function: format!("{name}({labels})"),
                        display,
                        file: String::new(),
                        target: None,
                    });
                }
                i = end;
            }
            Tok::Punct('{') => {
                scopes.push(Scope {
                    names: pending_type.take().unwrap_or_default(),
                });
                pending = PendingDecl::default();
                i += 1;
            }
            Tok::Punct('}') => {
                scopes.pop();
                pending = PendingDecl::default();
                pending_type = None;
                i += 1;
            }
            Tok::Punct(';') => {
                pending = PendingDecl::default();
                i += 1;
            }
            _ => i += 1,
        }
    }
}

/// Index just past the bracket group opened at `open` (`(` or `<`). Only that bracket pair
/// is counted, so `->` and comparisons inside parentheses do not end the group early.
fn skip_balanced(toks: &[Tok], open: usize) -> usize {
    let (o, c) = match toks.get(open) {
        Some(Tok::Punct('<')) => ('<', '>'),
        _ => ('(', ')'),
    };
    let mut depth = 0isize;
    for (i, tok) in toks.iter().enumerate().skip(open) {
        if *tok == Tok::Punct(o) {
            depth += 1;
        } else if *tok == Tok::Punct(c) && !is_arrow_head(toks, i) {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
    }
    toks.len()
}

/// Whether `toks[i]` is the `>` of a `->`.
fn is_arrow_head(toks: &[Tok], i: usize) -> bool {
    toks[i] == Tok::Punct('>') && i > 0 && toks[i - 1] == Tok::Punct('-')
}

/// `label:` per parameter, from the tokens between a function's parentheses.
fn argument_labels(params: &[Tok]) -> String {
    let mut out = String::new();
    let mut depth = 0isize;
    let mut head: Vec<&str> = Vec::new();
    let mut in_head = true;
    for (i, tok) in params.iter().enumerate() {
        match tok {
            Tok::Punct('>') if is_arrow_head(params, i) => {}
            Tok::Punct('(' | '[' | '<') => depth += 1,
            Tok::Punct(')' | ']' | '>') => depth -= 1,
            Tok::Punct(',') if depth == 0 => {
                in_head = true;
                head.clear();
            }
            Tok::Punct(':') if depth == 0 && in_head => {
                if let Some(label) = head.first() {
                    out.push_str(label);
                    out.push(':');
                }
                in_head = false;
            }
            Tok::Ident(id) if depth == 0 && in_head => head.push(id),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
#[path = "swift_testing_index_tests.rs"]
mod tests;
