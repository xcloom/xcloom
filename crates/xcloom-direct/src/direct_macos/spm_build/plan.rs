//! SwiftPM graph loading, deployment-target clamping, target closure collection, and overlapped Xcode deferral rules.

use super::{
    fs, load_full_spm_graph, normalize_spm_identity, parse_spm_package_manifest_confined,
    ApplePlatform, BTreeMap, BTreeSet, FullSpmGraph, MacosDirectBuildOptions, MacosDirectToolchain,
    Path, PathBuf, PbxSourceFile, ResolvedPbxTarget, ResolvedSpmTarget, SourceLanguage,
    SpmTargetType,
};
use anyhow::Result;
use rayon::prelude::*;

fn spm_platform_min_floor(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator | ApplePlatform::TvOs => "12.0",
        ApplePlatform::MacOs => "10.13",
        ApplePlatform::WatchOs => "4.0",
        ApplePlatform::VisionOs => "1.0",
    }
}

fn parse_os_version_tuple(v: &str) -> (u32, u32) {
    let mut it = v.trim().split('.');
    let maj = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let min = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    (maj, min)
}

/// Resolve a SwiftPM target's effective deployment target:
/// - If the package declares `platforms:` for `platform`, clamp up to the toolchain platform floor
///   (so legacy `.iOS(.v9)` compiles on arm64 simulator while `.iOS(.v13)` is preserved instead of
///   raising to an iOS 18+ app's `IPHONEOS_DEPLOYMENT_TARGET`).
/// - If an external package omits `platforms:` (e.g. `swift-log`, `swift-protobuf`), use SwiftPM's
///   platform floor (`12.0` for iOS) so downstream `.iOS(.v13)` / `.iOS(.v15)` packages can import
///   its `.swiftmodule` without a deployment-target mismatch error.
/// - Local packages without `platforms:` inherit `fallback_min_os`.
pub(in crate::direct_macos) fn resolve_spm_target_min_os(
    spec: &ResolvedSpmTarget,
    fallback_min_os: &str,
    platform: ApplePlatform,
    is_external_pkg: bool,
) -> String {
    resolve_spm_target_min_os_with_sdk_floor(spec, fallback_min_os, platform, is_external_pkg, None)
}

pub(in crate::direct_macos) fn resolve_spm_target_min_os_with_sdk_floor(
    spec: &ResolvedSpmTarget,
    fallback_min_os: &str,
    platform: ApplePlatform,
    is_external_pkg: bool,
    sdk_min_os: Option<&str>,
) -> String {
    let builtin_floor = spm_platform_min_floor(platform);
    let floor = sdk_min_os
        .map(str::trim)
        .filter(|s| {
            !s.is_empty() && parse_os_version_tuple(s) > parse_os_version_tuple(builtin_floor)
        })
        .unwrap_or(builtin_floor);
    let cand = spec
        .deployment_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if is_external_pkg {
            floor
        } else {
            fallback_min_os
        });
    if parse_os_version_tuple(cand) < parse_os_version_tuple(floor) {
        floor.to_string()
    } else {
        cand.to_string()
    }
}

pub(super) fn compute_effective_spm_min_os_map(
    needed: &BTreeSet<String>,
    graph: &FullSpmGraph,
    canon_source_root: &Path,
    fallback_min_os: &str,
    platform: ApplePlatform,
    sdk_min_os: Option<&str>,
) -> BTreeMap<String, String> {
    struct MinOsCtx<'a> {
        needed: &'a BTreeSet<String>,
        graph: &'a FullSpmGraph,
        canon_source_root: &'a Path,
        fallback_min_os: &'a str,
        platform: ApplePlatform,
        sdk_min_os: Option<&'a str>,
    }
    fn visit(
        tk: &str,
        ctx: &MinOsCtx<'_>,
        memo: &mut BTreeMap<String, String>,
        visiting: &mut BTreeSet<String>,
    ) -> String {
        if let Some(v) = memo.get(tk) {
            return v.clone();
        }
        let Some(spec) = ctx.graph.targets.get(tk) else {
            return ctx.fallback_min_os.to_string();
        };
        let is_ext = !spec.package_root.starts_with(ctx.canon_source_root);
        let mut best = resolve_spm_target_min_os_with_sdk_floor(
            spec,
            ctx.fallback_min_os,
            ctx.platform,
            is_ext,
            ctx.sdk_min_os,
        );
        if visiting.insert(tk.to_string()) {
            for dk in ctx.graph.compile_dep_keys(tk) {
                if ctx.needed.contains(dk) {
                    let dep_ver = visit(dk, ctx, memo, visiting);
                    if parse_os_version_tuple(&dep_ver) > parse_os_version_tuple(&best) {
                        best = dep_ver;
                    }
                }
            }
            visiting.remove(tk);
        }
        memo.insert(tk.to_string(), best.clone());
        best
    }
    let ctx = MinOsCtx {
        needed,
        graph,
        canon_source_root,
        fallback_min_os,
        platform,
        sdk_min_os,
    };
    let mut memo: BTreeMap<String, String> = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for tk in needed {
        visit(tk, &ctx, &mut memo, &mut visiting);
    }
    memo
}

/// Collect the transitive target-platform SPM target closure reachable from `roots`.
///
/// Host `.macro(...)` targets are compiled for the host by `compile_host_macro_target` and are
/// never linked into the target-platform binary, so macro-only dependencies (such as all 15
/// `swift-syntax` targets) are NOT pulled into the target-platform compile graph unless a regular
/// non-macro target also depends on them.
pub(super) fn collect_needed_spm_targets(
    graph: &FullSpmGraph,
    roots: Vec<String>,
) -> BTreeSet<String> {
    let mut needed: BTreeSet<String> = BTreeSet::new();
    let mut stack = roots;
    while let Some(tk) = stack.pop() {
        if !graph.targets.contains_key(&tk) || !needed.insert(tk.clone()) {
            continue;
        }
        let spec = &graph.targets[&tk];
        if spec.target_type != SpmTargetType::Macro {
            for dk in &spec.dependency_keys {
                if graph.targets.contains_key(dk) {
                    stack.push(dk.clone());
                }
            }
        }
    }
    needed
}

fn read_swift_source_bounded(path: &Path, package_root: &Path) -> Option<String> {
    use xcloom_core::fs_safe::{read_bounded_regular_bytes, BoundedReadError};
    use xcloom_core::swift_syntax::MAX_SWIFT_CST_BYTES;

    let limit = MAX_SWIFT_CST_BYTES as u64;
    let bytes = match read_bounded_regular_bytes(path, limit, Some(package_root)) {
        Ok(b) => b,
        Err(BoundedReadError::Symlink) => {
            let canon = fs::canonicalize(path).ok()?;
            read_bounded_regular_bytes(&canon, limit, Some(package_root)).ok()?
        }
        Err(_) => return None,
    };
    String::from_utf8(bytes).ok()
}

fn is_swift_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Fast zero-allocation pre-filter checking whether `text` contains any `import ... <Candidate>`
/// sequence where `<Candidate>` is in `candidates`. Only matching files run full CST parsing.
fn fast_file_may_import_candidate(text: &str, candidates: &BTreeSet<&str>) -> bool {
    let bytes = text.as_bytes();
    for (pos, _) in text.match_indices("import") {
        if pos > 0 && is_swift_ident_byte(bytes[pos - 1]) {
            continue;
        }
        let mut i = pos + "import".len();
        if i >= bytes.len() || !bytes[i].is_ascii_whitespace() {
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let read_ident = |start: usize| -> (usize, &str) {
            let mut s = start;
            if s < bytes.len() && bytes[s] == b'`' {
                s += 1;
                let id_start = s;
                while s < bytes.len() && bytes[s] != b'`' && bytes[s] != b'\n' {
                    s += 1;
                }
                let end = s;
                if s < bytes.len() && bytes[s] == b'`' {
                    s += 1;
                }
                (s, &text[id_start..end])
            } else {
                let id_start = s;
                while s < bytes.len() && is_swift_ident_byte(bytes[s]) {
                    s += 1;
                }
                (s, &text[id_start..s])
            }
        };
        let (after_first, first) = read_ident(i);
        if first.is_empty() {
            continue;
        }
        let module_ident = if matches!(
            first,
            "typealias"
                | "struct"
                | "class"
                | "enum"
                | "protocol"
                | "let"
                | "var"
                | "func"
                | "actor"
        ) {
            let mut j = after_first;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            read_ident(j).1
        } else {
            first
        };
        if !module_ident.is_empty() && candidates.contains(module_ident) {
            return true;
        }
    }
    false
}

fn platform_matches_swift_os_name(platform: ApplePlatform, os_name: &str) -> Option<bool> {
    match os_name {
        "iOS" => Some(matches!(
            platform,
            ApplePlatform::Ios | ApplePlatform::IosSimulator
        )),
        "macOS" | "OSX" => Some(platform == ApplePlatform::MacOs),
        "watchOS" => Some(platform == ApplePlatform::WatchOs),
        "tvOS" => Some(platform == ApplePlatform::TvOs),
        "visionOS" => Some(platform == ApplePlatform::VisionOs),
        "Linux" | "Windows" | "Android" | "FreeBSD" | "OpenBSD" | "WASI" | "PS4" | "Cygwin" => {
            Some(false)
        }
        _ => None,
    }
}

fn strip_swift_directive_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                if block_depth == 0 {
                    out.push(' ');
                }
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_directive_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    match rest.chars().next() {
        None => Some(""),
        Some(c) if !(c.is_ascii_alphanumeric() || c == '_') => Some(rest),
        _ => None,
    }
}

fn kleene_not(v: Option<bool>) -> Option<bool> {
    v.map(|b| !b)
}

fn kleene_and(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

fn kleene_or(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

struct SwiftCondParser<'a> {
    src: &'a str,
    pos: usize,
    platform: ApplePlatform,
    forced_false_can_import: Option<&'a str>,
}

impl<'a> SwiftCondParser<'a> {
    fn skip_ws(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() && bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_expr(&mut self) -> Option<bool> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Option<bool> {
        let mut lhs = self.parse_and();
        while self.eat("||") {
            let rhs = self.parse_and();
            lhs = kleene_or(lhs, rhs);
        }
        lhs
    }

    fn parse_and(&mut self) -> Option<bool> {
        let mut lhs = self.parse_unary();
        while self.eat("&&") {
            let rhs = self.parse_unary();
            lhs = kleene_and(lhs, rhs);
        }
        lhs
    }

    fn parse_unary(&mut self) -> Option<bool> {
        self.skip_ws();
        if self.src[self.pos..].starts_with('!') && !self.src[self.pos..].starts_with("!=") {
            self.pos += 1;
            return kleene_not(self.parse_unary());
        }
        self.parse_primary()
    }

    fn parse_balanced_parens(&mut self) -> Option<&'a str> {
        self.skip_ws();
        if !self.src[self.pos..].starts_with('(') {
            return None;
        }
        let start = self.pos + 1;
        let bytes = self.src.as_bytes();
        let mut depth = 1usize;
        let mut i = start;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        self.pos = i + 1;
                        return Some(&self.src[start..i]);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        self.pos = bytes.len();
        None
    }

    fn parse_primary(&mut self) -> Option<bool> {
        self.skip_ws();
        if self.src[self.pos..].starts_with('(') {
            self.pos += 1;
            let inner = self.parse_expr();
            let _ = self.eat(")");
            return inner;
        }
        let start = self.pos;
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() && is_swift_ident_byte(bytes[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let ident = &self.src[start..self.pos];
        let args = self.parse_balanced_parens();
        match (ident, args) {
            ("true", None) => Some(true),
            ("false", None) => Some(false),
            ("os", Some(inner)) => platform_matches_swift_os_name(self.platform, inner.trim()),
            ("targetEnvironment", Some(inner)) => match inner.trim() {
                "simulator" => Some(self.platform == ApplePlatform::IosSimulator),
                "macCatalyst" => Some(false),
                _ => None,
            },
            ("canImport", Some(inner)) => {
                let first_arg = inner
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('`');
                match self.forced_false_can_import {
                    Some(name) if name == first_arg => Some(false),
                    None if !inner.contains(',') && TEST_FRAMEWORKS.contains(&first_arg) => {
                        Some(true)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Evaluate a Swift `#if` / `#elseif` boolean expression under Kleene three-valued logic.
///
/// Sibling discovery assumes the candidate module is absent. The simulator test scan
/// assumes unversioned developer test modules are available. Other predicates can stay unknown.
fn eval_swift_cond_expr(
    cond: &str,
    platform: ApplePlatform,
    forced_false_can_import: Option<&str>,
) -> Option<bool> {
    let mut parser = SwiftCondParser {
        src: cond,
        pos: 0,
        platform,
        forced_false_can_import,
    };
    let val = parser.parse_expr();
    parser.skip_ws();
    if parser.pos == parser.src.len() {
        val
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct SwiftCondFrame {
    /// Conditions of preceding `#if` / `#elseif` branches in this block (all negated for the
    /// active branch).
    prior_branch_conds: Vec<String>,
    /// Condition of the current `#if` / `#elseif` branch (`None` inside `#else`).
    current_cond: Option<String>,
}

impl SwiftCondFrame {
    /// Returns `true` when this branch is provably unreachable under `platform` (or under
    /// `canImport(mod_name) == false` when checking whether `import <mod_name>` is optional).
    fn is_inactive(&self, platform: ApplePlatform, forced_false_can_import: Option<&str>) -> bool {
        let mut active = Some(true);
        for prior in &self.prior_branch_conds {
            let p_val = eval_swift_cond_expr(prior, platform, forced_false_can_import);
            active = kleene_and(active, kleene_not(p_val));
        }
        if let Some(ref cur) = self.current_cond {
            let c_val = eval_swift_cond_expr(cur, platform, forced_false_can_import);
            active = kleene_and(active, c_val);
        }
        active == Some(false)
    }
}

fn first_cst_simple_ident<'a>(
    node: xcloom_core::swift_syntax::tree_sitter::Node<'_>,
    source: &'a str,
) -> Option<&'a str> {
    if node.kind() == "simple_identifier" {
        let text = source[node.byte_range()].trim().trim_matches('`');
        return (!text.is_empty()).then_some(text);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = first_cst_simple_ident(child, source) {
            return Some(found);
        }
    }
    None
}

/// Extract top-level Swift module names imported by `source` that are NOT guarded by a positive
/// `#if canImport(<Module>)` or a provably inactive `#if` branch for `platform`.
pub(super) fn extract_required_swift_imports_for_platform(
    source: &str,
    platform: ApplePlatform,
) -> Vec<String> {
    swift_imports_for_platform::<true>(source, platform)
}

const TEST_FRAMEWORKS: [&str; 2] = ["XCTest", "Testing"];

// Direct exposes the developer test modules to Swift compilation. A guarded import
// can therefore autolink one even though it's optional for sibling dependency discovery.
pub(crate) fn simulator_test_framework(bytes: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !TEST_FRAMEWORKS.iter().any(|&name| text.contains(name)) {
        return None;
    }
    let imports = swift_imports_for_platform::<false>(text, ApplePlatform::IosSimulator);
    TEST_FRAMEWORKS
        .into_iter()
        .find(|&name| imports.iter().any(|i| i == name))
}

fn swift_imports_for_platform<const REQUIRED: bool>(
    source: &str,
    platform: ApplePlatform,
) -> Vec<String> {
    let Ok(tree) = xcloom_core::swift_syntax::parse_swift_cst(source) else {
        return Vec::new();
    };
    let mut cond_stack: Vec<SwiftCondFrame> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();

    fn apply_directive(raw: &str, cond_stack: &mut Vec<SwiftCondFrame>) {
        let cleaned = strip_swift_directive_comments(raw);
        let trimmed = cleaned.trim();
        if let Some(rest) = strip_directive_keyword(trimmed, "#if") {
            cond_stack.push(SwiftCondFrame {
                prior_branch_conds: Vec::new(),
                current_cond: Some(rest.trim().to_string()),
            });
        } else if let Some(rest) = strip_directive_keyword(trimmed, "#elseif") {
            if let Some(last) = cond_stack.last_mut() {
                if let Some(prev) = last.current_cond.take() {
                    last.prior_branch_conds.push(prev);
                }
                last.current_cond = Some(rest.trim().to_string());
            }
        } else if strip_directive_keyword(trimmed, "#else").is_some() {
            if let Some(last) = cond_stack.last_mut()
                && let Some(prev) = last.current_cond.take()
            {
                last.prior_branch_conds.push(prev);
            }
        } else if strip_directive_keyword(trimmed, "#endif").is_some() {
            cond_stack.pop();
        }
    }

    fn apply_directive_span(
        source: &str,
        start_byte: usize,
        end_byte: usize,
        allow_multiline: bool,
        cond_stack: &mut Vec<SwiftCondFrame>,
        last_directive_line_end: &mut usize,
    ) {
        let mut cursor = start_byte;
        while cursor < end_byte {
            let line_end = source[cursor..]
                .find('\n')
                .map(|off| cursor + off)
                .unwrap_or(source.len());
            let slice = &source[cursor..line_end];
            if slice.trim_start().starts_with('#') && cursor >= *last_directive_line_end {
                let full_end = if allow_multiline
                    && end_byte > line_end
                    && !source[line_end..end_byte]
                        .lines()
                        .skip(1)
                        .any(|l| l.trim_start().starts_with('#'))
                {
                    // Multi-line `#if` condition on a valid `"directive"` CST node.
                    end_byte
                } else {
                    line_end
                };
                apply_directive(&source[cursor..full_end], cond_stack);
                *last_directive_line_end = full_end;
                cursor = full_end.saturating_add(1);
                continue;
            }
            cursor = line_end.saturating_add(1);
        }
    }

    fn walk<const REQUIRED: bool>(
        node: xcloom_core::swift_syntax::tree_sitter::Node<'_>,
        source: &str,
        platform: ApplePlatform,
        cond_stack: &mut Vec<SwiftCondFrame>,
        last_directive_line_end: &mut usize,
        seen: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        match node.kind() {
            "comment"
            | "multiline_comment"
            | "line_string_literal"
            | "multi_line_string_literal"
            | "raw_string_literal" => return,
            "ERROR" => {
                // Newer Swift directive syntax (such as `#if canImport(Mod, _version: 1.0)`) or
                // whitespace-free directives (`#if(os(macOS))`) can produce an `ERROR` node in
                // tree-sitter-swift (sometimes splitting mid-line before `)` or `// comment`);
                // cap each recovered directive at `line_end` while ignoring broken code tokens.
                apply_directive_span(
                    source,
                    node.start_byte(),
                    node.end_byte(),
                    false,
                    cond_stack,
                    last_directive_line_end,
                );
                return;
            }
            "directive" => {
                apply_directive_span(
                    source,
                    node.start_byte(),
                    node.end_byte(),
                    true,
                    cond_stack,
                    last_directive_line_end,
                );
                return;
            }
            "import_declaration" => {
                if node.has_error() {
                    return;
                }
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "identifier" {
                        if let Some(mod_name) = first_cst_simple_ident(child, source) {
                            let skipped = cond_stack.iter().any(|frame| {
                                frame.is_inactive(platform, REQUIRED.then_some(mod_name))
                            });
                            if !skipped && seen.insert(mod_name.to_string()) {
                                out.push(mod_name.to_string());
                            }
                        }
                        break;
                    }
                }
                return;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk::<REQUIRED>(
                child,
                source,
                platform,
                cond_stack,
                last_directive_line_end,
                seen,
                out,
            );
        }
    }

    let mut last_directive_line_end = 0usize;
    walk::<REQUIRED>(
        tree.root_node(),
        source,
        platform,
        &mut cond_stack,
        &mut last_directive_line_end,
        &mut seen,
        &mut out,
    );
    out
}

fn spm_target_can_reach(
    graph: &FullSpmGraph,
    needed: &BTreeSet<String>,
    start: &str,
    goal: &str,
) -> bool {
    if start == goal {
        return true;
    }
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = vec![start];
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(spec) = graph.targets.get(cur)
            && spec.target_type != SpmTargetType::Macro
        {
            for dk in graph.compile_dep_keys(cur) {
                if dk == goal {
                    return true;
                }
                if needed.contains(dk) && !visited.contains(dk) {
                    stack.push(dk);
                }
            }
        }
    }
    false
}

/// Mirror Xcode's shared `BUILT_PRODUCTS_DIR` compile-time module visibility across SwiftPM
/// targets participating in the same Xcode build graph (`needed`).
///
/// In Xcode (`SWBBuildService`), every SwiftPM target emits its `.swiftmodule` into one shared
/// `BUILT_PRODUCTS_DIR` and passes `-I <BUILT_PRODUCTS_DIR>`, so a local SwiftPM target can
/// import a sibling SwiftPM module linked elsewhere in the project even when omitted from its
/// own `Package.swift` `dependencies:` (for example, a static local package importing a module
/// whose runtime binary is supplied via a dynamic wrapper package linked by a host framework).
///
/// Direct Engine isolates each SwiftPM target into its own output directory for deterministic
/// per-target CAS caching. This pass scans required Swift imports against unambiguous sibling
/// modules already in `needed` and records cycle-free **compile-only** edges in
/// `graph.implicit_compile_deps` (never mutating `spec.dependency_keys`), so compile scheduling,
/// deployment-target clamping, `-I` search paths, explicit module scanning, and CAS keys remain
/// race-free and cache-sound without ever duplicating static link closures, altering `-force_load`
/// ownership, or leaking XCFrameworks/linker flags/resource bundles.
pub(super) fn augment_implicit_sibling_spm_import_deps(
    graph: &mut FullSpmGraph,
    needed: &BTreeSet<String>,
    platform: ApplePlatform,
) -> BTreeMap<String, Vec<String>> {
    let mut module_to_keys: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for tk in needed {
        if let Some(spec) = graph.targets.get(tk)
            && matches!(
                spec.target_type,
                SpmTargetType::Regular
                    | SpmTargetType::Executable
                    | SpmTargetType::System
                    | SpmTargetType::Binary
            )
            && !spec.module_name.is_empty()
        {
            module_to_keys
                .entry(spec.module_name.clone())
                .or_default()
                .push(tk.clone());
        }
    }
    let unique_modules: BTreeMap<String, String> = module_to_keys
        .into_iter()
        .filter_map(|(m, mut keys)| (keys.len() == 1).then(|| (m, keys.remove(0))))
        .collect();
    if unique_modules.len() < 2 {
        return BTreeMap::new();
    }

    let scan_jobs: Vec<(String, BTreeMap<String, String>)> = needed
        .iter()
        .filter_map(|tk| {
            let spec = graph.targets.get(tk)?;
            if !matches!(
                spec.target_type,
                SpmTargetType::Regular | SpmTargetType::Executable
            ) || !spec
                .sources
                .iter()
                .any(|s| s.language == SourceLanguage::Swift)
            {
                return None;
            }
            let mut already_visible: BTreeSet<String> = BTreeSet::new();
            let mut stack: Vec<String> = vec![tk.clone()];
            while let Some(cur) = stack.pop() {
                if !already_visible.insert(cur.clone()) {
                    continue;
                }
                if let Some(s) = graph.targets.get(&cur)
                    && s.target_type != SpmTargetType::Macro
                {
                    for dk in graph.compile_dep_keys(&cur) {
                        if needed.contains(dk) && !already_visible.contains(dk) {
                            stack.push(dk.to_string());
                        }
                    }
                }
            }
            let mut cands: BTreeMap<String, String> = BTreeMap::new();
            for (mod_name, dep_key) in &unique_modules {
                if !already_visible.contains(dep_key)
                    && !spm_target_can_reach(graph, needed, dep_key, tk)
                {
                    cands.insert(mod_name.clone(), dep_key.clone());
                }
            }
            (!cands.is_empty()).then(|| (tk.clone(), cands))
        })
        .collect();

    if scan_jobs.is_empty() {
        return BTreeMap::new();
    }

    let discovered: Vec<(String, Vec<String>)> = scan_jobs
        .par_iter()
        .filter_map(|(tk, cands)| {
            let spec = graph.targets.get(tk)?;
            let cand_names: BTreeSet<&str> = cands.keys().map(String::as_str).collect();
            let mut matched_keys: BTreeSet<String> = BTreeSet::new();
            for src in &spec.sources {
                if src.language != SourceLanguage::Swift {
                    continue;
                }
                let Some(text) = read_swift_source_bounded(&src.path, &spec.package_root) else {
                    continue;
                };
                if !fast_file_may_import_candidate(&text, &cand_names) {
                    continue;
                }
                for imp in extract_required_swift_imports_for_platform(&text, platform) {
                    if let Some(dep_key) = cands.get(&imp) {
                        matched_keys.insert(dep_key.clone());
                    }
                }
            }
            (!matched_keys.is_empty()).then(|| (tk.clone(), matched_keys.into_iter().collect()))
        })
        .collect();

    let mut added_by_target: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (tk, dep_keys) in discovered {
        for dep_key in dep_keys {
            if spm_target_can_reach(graph, needed, &dep_key, &tk) {
                continue;
            }
            let already_declared = graph
                .targets
                .get(&tk)
                .is_some_and(|s| s.dependency_keys.contains(&dep_key));
            if already_declared {
                continue;
            }
            let entry = graph.implicit_compile_deps.entry(tk.clone()).or_default();
            if !entry.contains(&dep_key) {
                entry.push(dep_key.clone());
                added_by_target.entry(tk.clone()).or_default().push(dep_key);
            }
        }
    }
    added_by_target
}

/// Mirror Xcode's shared `BUILT_PRODUCTS_DIR` compile-time module and `.xcframework` visibility
/// for an Xcode target (`sources`) whose Swift files `import <Module>` from an already-built
/// SwiftPM target in the same build graph (`needed`) that was omitted from the target's own
/// `packageProductDependencies` (for example an app extension importing a dynamic `.xcframework`
/// linked by its host app).
pub(in crate::direct_macos) fn discover_shared_spm_import_keys_for_xcode_target(
    sources: &[PbxSourceFile],
    source_root: &Path,
    graph: &FullSpmGraph,
    needed: &BTreeSet<String>,
    already_keys: &BTreeSet<String>,
    platform: ApplePlatform,
) -> Vec<String> {
    if needed.is_empty() || !sources.iter().any(|s| s.language == SourceLanguage::Swift) {
        return Vec::new();
    }
    let mut module_to_keys: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for tk in needed {
        if already_keys.contains(tk) {
            continue;
        }
        let Some(spec) = graph.targets.get(tk) else {
            continue;
        };
        if !matches!(
            spec.target_type,
            SpmTargetType::Regular
                | SpmTargetType::Executable
                | SpmTargetType::System
                | SpmTargetType::Binary
        ) {
            continue;
        }
        if !spec.module_name.is_empty() {
            module_to_keys
                .entry(spec.module_name.clone())
                .or_default()
                .push(tk.clone());
        }
        if let Some(ref xcf) = spec.binary_xcframework_path
            && let Some(stem) = xcf.file_stem().and_then(|s| s.to_str())
            && !stem.is_empty()
            && stem != spec.module_name
        {
            module_to_keys
                .entry(stem.to_string())
                .or_default()
                .push(tk.clone());
        }
    }
    let cands: BTreeMap<String, String> = module_to_keys
        .into_iter()
        .filter_map(|(m, mut keys)| {
            keys.sort();
            keys.dedup();
            (keys.len() == 1).then(|| (m, keys.remove(0)))
        })
        .collect();
    if cands.is_empty() {
        return Vec::new();
    }
    let cand_names: BTreeSet<&str> = cands.keys().map(String::as_str).collect();
    let mut matched: BTreeSet<String> = BTreeSet::new();
    for src in sources {
        if src.language != SourceLanguage::Swift {
            continue;
        }
        let Some(text) = read_swift_source_bounded(&src.path, source_root) else {
            continue;
        };
        if !fast_file_may_import_candidate(&text, &cand_names) {
            continue;
        }
        for imp in extract_required_swift_imports_for_platform(&text, platform) {
            if let Some(dep_key) = cands.get(&imp) {
                matched.insert(dep_key.clone());
            }
        }
    }
    matched.into_iter().collect()
}

/// Load the transitive SwiftPM dependency graph (disk-cached `dump-package` when trusted, or
/// confined pure-Rust local manifest parsing when untrusted).
pub(in crate::direct_macos) fn load_app_spm_graph(
    tc: &MacosDirectToolchain,
    opts: &MacosDirectBuildOptions,
    source_root: &Path,
    spm_seed_locals: &[PathBuf],
    spm_seed_remotes: &[String],
    spm_seed_products: &[(Option<String>, String)],
    is_debug: bool,
) -> Result<FullSpmGraph> {
    if opts.allow_untrusted_plugins {
        return load_full_spm_graph(
            &tc.swift_bin,
            &tc.developer_dir,
            &tc.swift_version,
            &opts.cache_dir,
            opts.global_cache_dir.as_deref(),
            source_root,
            spm_seed_locals,
            spm_seed_remotes,
            spm_seed_products,
            &opts.cloned_source_packages_dirs,
            opts.platform,
            is_debug,
            opts.allow_untrusted_plugins,
        );
    }
    let mut g = FullSpmGraph::default();
    for ldir in spm_seed_locals {
        let parsed =
            parse_spm_package_manifest_confined(ldir, source_root, None, Some(&tc.swift_version))?;
        let id = normalize_spm_identity(&parsed.package_name);
        for prod in &parsed.products {
            crate::spm_graph::validate_single_path_component(&prod.name, "SwiftPM product name")?;
            let tkeys: Vec<String> = prod
                .targets
                .iter()
                .map(|tn| format!("{id}::{tn}"))
                .collect();
            g.scoped_products.insert(
                (id.clone(), prod.name.clone()),
                crate::spm_graph::SpmScopedProduct {
                    package_identity: id.clone(),
                    name: prod.name.clone(),
                    kind: prod.kind,
                    target_keys: tkeys.clone(),
                },
            );
            g.products_by_name.insert(prod.name.clone(), tkeys);
        }
        for t in parsed.targets {
            let k = format!("{id}::{}", t.name);
            let dep_keys: Vec<String> = t
                .dependencies
                .iter()
                .map(|d| format!("{id}::{d}"))
                .collect();
            g.targets.insert(
                k.clone(),
                ResolvedSpmTarget {
                    key: k,
                    package_identity: id.clone(),
                    package_name: parsed.package_name.clone(),
                    package_root: parsed.root_dir.clone(),
                    name: t.name.clone(),
                    module_name: t.module_name.clone(),
                    target_type: SpmTargetType::Regular,
                    target_dir: t.target_dir,
                    public_headers_dir: t.public_headers_dir,
                    sources: t.sources,
                    resources: t.resources,
                    copy_resources: Vec::new(),
                    core_data_models: Vec::new(),
                    core_data_mapping_models: Vec::new(),
                    dependency_keys: dep_keys,
                    // The confined parser neither evaluates dependency conditions nor resolves
                    // products, so this graph cannot vouch for a host build's closure.
                    has_unrepresented_host_deps: true,
                    plugin_usages: Vec::new(),
                    swift_language_mode: "5".into(),
                    deployment_target: None,
                    package_access: true,
                    swift_flags: Vec::new(),
                    c_flags: Vec::new(),
                    cxx_flags: Vec::new(),
                    c_language_standard: None,
                    cxx_language_standard: None,
                    linker_frameworks: Vec::new(),
                    linker_libraries: Vec::new(),
                    binary_xcframework_path: None,
                    system_modulemap_path: None,
                    header_search_dirs: t.header_search_dirs,
                },
            );
        }
    }
    Ok(g)
}

/// Identify Xcode targets that must skip overlapped Phase-2 precompilation and run strictly in
/// topological order during Phase 3 (plus all non-appex downstream targets transitively depending
/// on them).
///
/// Frameworks, static libraries, project headers, and transitive SwiftPM product consumers ARE
/// compiled overlapped inside Phase 2 with Stage-1 interface pipelining (`PbxCompileInterface`).
/// Deferral propagates only across compile-time non-appex dependencies (an app never imports an
/// embedded `.appex` at compile time).
pub(in crate::direct_macos) fn compute_deferred_overlapped_pbx_ids<'a>(
    pbx_targets: &[&'a ResolvedPbxTarget],
    delegated_target_ids: &BTreeSet<String>,
    trusted_scripts: bool,
) -> BTreeSet<&'a str> {
    let pbx_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        pbx_targets.iter().map(|t| (t.id.as_str(), *t)).collect();
    let script_needs_linked_dep_products = |t: &ResolvedPbxTarget| -> bool {
        let has_non_appex_dep = t.dependency_target_ids.iter().any(|did| {
            pbx_by_id
                .get(did.as_str())
                .is_some_and(|dep| !dep.is_app_extension())
        });
        if !has_non_appex_dep {
            return false;
        }
        t.shell_script_phases.iter().any(|p| {
            if !matches!(
                p.stage,
                crate::pbxproj_build::PbxScriptStage::PreCompile
                    | crate::pbxproj_build::PbxScriptStage::PostCompile
            ) {
                return false;
            }
            let touches_products = |s: &str| {
                s.contains("BUILT_PRODUCTS_DIR")
                    || s.contains("TARGET_BUILD_DIR")
                    || s.contains("CONFIGURATION_BUILD_DIR")
                    || s.contains("FRAMEWORKS_FOLDER_PATH")
            };
            touches_products(&p.shell_script)
                || p.input_paths.iter().any(|s| touches_products(s))
                || p.output_paths.iter().any(|s| touches_products(s))
        })
    };
    let mut deferred_pbx_ids: BTreeSet<&str> = pbx_targets
        .iter()
        .filter(|t| {
            t.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE
                || t.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
                || delegated_target_ids.contains(&t.id)
                || !t.intent_definitions.is_empty()
                || !t.ml_models.is_empty()
                || !t.build_rules.is_empty()
                || (trusted_scripts && script_needs_linked_dep_products(t))
        })
        .map(|t| t.id.as_str())
        .collect();
    loop {
        let mut grew = false;
        for t in pbx_targets {
            if !deferred_pbx_ids.contains(t.id.as_str())
                && t.dependency_target_ids.iter().any(|did| {
                    deferred_pbx_ids.contains(did.as_str())
                        && pbx_by_id
                            .get(did.as_str())
                            .is_none_or(|dep| !dep.is_app_extension())
                })
            {
                deferred_pbx_ids.insert(t.id.as_str());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    deferred_pbx_ids
}
