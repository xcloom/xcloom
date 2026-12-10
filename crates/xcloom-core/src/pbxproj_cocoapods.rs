//! Canonical detector for active CocoaPods integration inside an `.xcodeproj` (`project.pbxproj`),
//! explicit `project '...'` targets declared in a `Podfile`, and the unified sibling-`Podfile`
//! exemption policy.
//!
//! Shared across `xcloom-frameworks` (`detect_project_for_container`), `xcloom-direct`
//! (`check_cocoapods_preflight_readiness`, `pbxproj_build::plan::resolve`), and `xcloom-worker`
//! so sibling `Podfile` files never hard-block an independent pure-SPM `.xcodeproj`, while
//! CocoaPods-integrated `.xcodeproj` bundles still fail closed when `Pods/` is missing.

use crate::fs_safe::read_bounded_regular_bytes;
use anyhow::{bail, Context, Result};
use plist::Value as PlistValue;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

const MAX_PBXPROJ_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PODFILE_BYTES: u64 = 512 * 1024;
const MAX_OPENSTEP_NESTING_DEPTH: usize = 64;

/// Return `true` when `xcodeproj_or_pbxproj` actively integrates CocoaPods via any of:
/// - an `XCBuildConfiguration` `baseConfigurationReference` (or `baseConfigurationReferenceRelativePath`)
///   pointing to a `Pods-*.xcconfig` / `Pods_*.xcconfig` / `Target Support Files/Pods*` file;
/// - a `PBXShellScriptBuildPhase` whose name starts with `[CP]`;
/// - a `PBXBuildFile` referencing a CocoaPods product (`libPods-*.a`, `libPods_*.a`,
///   `Pods_*.framework`, or `Pods-*.framework`) — ignoring unused orphan `PBXFileReference` entries
///   that no `PBXBuildFile` links;
/// - a CocoaPods build setting (`PODS_ROOT`, `PODS_PODFILE_DIR_PATH`, or
///   `PODS_CONFIGURATION_BUILD_DIR`) in an `XCBuildConfiguration`'s `buildSettings`.
pub fn xcodeproj_integrates_cocoapods(xcodeproj_or_pbxproj: &Path) -> Result<bool> {
    let pbxproj_path = if xcodeproj_or_pbxproj.is_dir() {
        xcodeproj_or_pbxproj.join("project.pbxproj")
    } else {
        xcodeproj_or_pbxproj.to_path_buf()
    };
    let bytes = read_bounded_regular_bytes(&pbxproj_path, MAX_PBXPROJ_BYTES, None)
        .map_err(|e| e.into_anyhow("project.pbxproj", &pbxproj_path, None, None))?;

    // Handle XML or binary plist `.pbxproj` files cleanly via `plist`.
    if bytes.starts_with(b"bplist") || bytes.starts_with(b"<?xml") || bytes.starts_with(b"<plist") {
        let val: PlistValue = plist::from_bytes(&bytes)
            .with_context(|| format!("parsing plist pbxproj {}", pbxproj_path.display()))?;
        return Ok(plist_pbxproj_integrates_cocoapods(&val));
    }

    let text = String::from_utf8_lossy(&bytes);
    openstep_pbxproj_integrates_cocoapods(&text)
        .with_context(|| format!("scanning OpenStep pbxproj {}", pbxproj_path.display()))
}

/// Extract explicit `project '<name>'` / `project "<name>"` project stems declared in a `Podfile`
/// (skipping Ruby `#` line comments and `=begin ... =end` comment blocks, and failing closed by
/// returning an empty list whenever a `project "..."` directive contains Ruby `#{...}`
/// interpolation). Returns normalized project basenames without `.xcodeproj`.
pub fn podfile_explicit_projects(podfile_path: &Path) -> Result<Vec<String>> {
    let bytes = read_bounded_regular_bytes(podfile_path, MAX_PODFILE_BYTES, None)
        .map_err(|e| e.into_anyhow("Podfile", podfile_path, None, None))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_podfile_explicit_projects_str(&text))
}

/// Canonical sibling-`Podfile` exemption policy shared by `xcloom-frameworks`,
/// `xcloom-direct/direct_macos/cocoapods.rs`, and `xcloom-direct/pbxproj_build/plan/resolve.rs`.
///
/// Returns `true` when an `.xcodeproj` (`proj_stem`) must NOT be blocked by a sibling `Podfile`:
/// - `pbx_integrates_cocoapods` MUST be `false` (any active CocoaPods integration never exempts);
/// - AND either `explicit_or_pure_spm` is `true` (an explicitly selected non-CocoaPods
///   `.xcodeproj`, or a pure-SPM `.xcodeproj` with no `Pods/Pods.xcodeproj`), OR `podfile_path`
///   declares non-empty static `project '...'` targets none of which matches `proj_stem`.
pub fn xcodeproj_exempt_from_sibling_podfile(
    proj_stem: &str,
    pbx_integrates_cocoapods: bool,
    explicit_or_pure_spm: bool,
    podfile_path: Option<&Path>,
) -> bool {
    if pbx_integrates_cocoapods {
        return false;
    }
    if explicit_or_pure_spm {
        return true;
    }
    let Some(pf) = podfile_path else {
        return false;
    };
    podfile_explicit_projects(pf).is_ok_and(|projs| {
        !projs.is_empty() && !projs.iter().any(|p| p.eq_ignore_ascii_case(proj_stem))
    })
}

/// Return `true` when `s` names a CocoaPods generated `.xcconfig` file.
pub fn is_cocoapods_xcconfig_path(s: &str) -> bool {
    let norm = s.replace('\\', "/");
    let leaf = norm.rsplit('/').next().unwrap_or(&norm);
    let lower_leaf = leaf.to_ascii_lowercase();
    let lower_norm = norm.to_ascii_lowercase();
    (lower_leaf.starts_with("pods-") || lower_leaf.starts_with("pods_"))
        && lower_leaf.ends_with(".xcconfig")
        || (lower_norm.contains("target support files/pods") && lower_leaf.ends_with(".xcconfig"))
}

/// Return `true` when `s` names a CocoaPods static library or umbrella framework product.
pub fn is_cocoapods_product_path(s: &str) -> bool {
    let norm = s.replace('\\', "/");
    let leaf = norm.rsplit('/').next().unwrap_or(&norm);
    let lower = leaf.to_ascii_lowercase();
    (lower.starts_with("libpods-") || lower.starts_with("libpods_")) && lower.ends_with(".a")
        || (lower.starts_with("pods_") || lower.starts_with("pods-"))
            && lower.ends_with(".framework")
}

/// Return `true` when a `PBXShellScriptBuildPhase` name belongs to CocoaPods (`[CP] ...`).
pub fn is_cocoapods_script_phase_name(name: &str) -> bool {
    name.trim().starts_with("[CP]")
}

/// Return `true` when `name` is a CocoaPods build setting key.
pub fn is_cocoapods_setting_name(name: &str) -> bool {
    matches!(
        name,
        "PODS_ROOT" | "PODS_PODFILE_DIR_PATH" | "PODS_CONFIGURATION_BUILD_DIR"
    )
}

/// Return `true` when a build setting value references a CocoaPods build setting variable.
pub fn is_cocoapods_setting_value(val: &str) -> bool {
    val.contains("PODS_ROOT")
        || val.contains("PODS_PODFILE_DIR_PATH")
        || val.contains("PODS_CONFIGURATION_BUILD_DIR")
}

fn plist_pbxproj_integrates_cocoapods(root: &PlistValue) -> bool {
    let Some(objects) = root
        .as_dictionary()
        .and_then(|d| d.get("objects"))
        .and_then(PlistValue::as_dictionary)
    else {
        return false;
    };

    let mut pod_xcconfig_refs = BTreeSet::new();
    let mut pod_product_refs = BTreeSet::new();
    for (id, val) in objects {
        let Some(obj) = val.as_dictionary() else {
            continue;
        };
        if obj.get("isa").and_then(PlistValue::as_string) == Some("PBXFileReference") {
            let name = obj
                .get("name")
                .and_then(PlistValue::as_string)
                .unwrap_or("");
            let path = obj
                .get("path")
                .and_then(PlistValue::as_string)
                .unwrap_or("");
            if is_cocoapods_xcconfig_path(name) || is_cocoapods_xcconfig_path(path) {
                pod_xcconfig_refs.insert(id.as_str());
            }
            if is_cocoapods_product_path(name) || is_cocoapods_product_path(path) {
                pod_product_refs.insert(id.as_str());
            }
        }
    }

    for obj_val in objects.values() {
        let Some(obj) = obj_val.as_dictionary() else {
            continue;
        };
        match obj.get("isa").and_then(PlistValue::as_string) {
            Some("XCBuildConfiguration") => {
                if let Some(bref) = obj
                    .get("baseConfigurationReference")
                    .and_then(PlistValue::as_string)
                    && pod_xcconfig_refs.contains(bref)
                {
                    return true;
                }
                if let Some(rel) = obj
                    .get("baseConfigurationReferenceRelativePath")
                    .and_then(PlistValue::as_string)
                    && is_cocoapods_xcconfig_path(rel)
                {
                    return true;
                }
                if let Some(bs) = obj.get("buildSettings").and_then(PlistValue::as_dictionary) {
                    for (k, v) in bs {
                        if is_cocoapods_setting_name(k.as_str()) {
                            return true;
                        }
                        if let Some(sv) = v.as_string()
                            && is_cocoapods_setting_value(sv)
                        {
                            return true;
                        }
                        if let Some(arr) = v.as_array()
                            && arr
                                .iter()
                                .filter_map(PlistValue::as_string)
                                .any(is_cocoapods_setting_value)
                        {
                            return true;
                        }
                    }
                }
            }
            Some("PBXShellScriptBuildPhase") => {
                if let Some(name) = obj.get("name").and_then(PlistValue::as_string)
                    && is_cocoapods_script_phase_name(name)
                {
                    return true;
                }
            }
            Some("PBXBuildFile") => {
                if let Some(fref) = obj.get("fileRef").and_then(PlistValue::as_string)
                    && pod_product_refs.contains(fref)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum OpenStepTok<'a> {
    Atom(Cow<'a, str>),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Eq,
    Semi,
    Comma,
}

struct OpenStepLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth_exceeded: bool,
}

impl<'a> OpenStepLexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth_exceeded: false,
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        self.pos = self.bytes.len();
                    }
                    continue;
                }
            }
            break;
        }
    }

    fn next_token(&mut self) -> Option<OpenStepTok<'a>> {
        self.skip_ws_and_comments();
        if self.pos >= self.bytes.len() {
            return None;
        }
        let b = self.bytes[self.pos];
        match b {
            b'{' => {
                self.pos += 1;
                Some(OpenStepTok::LBrace)
            }
            b'}' => {
                self.pos += 1;
                Some(OpenStepTok::RBrace)
            }
            b'(' => {
                self.pos += 1;
                Some(OpenStepTok::LParen)
            }
            b')' => {
                self.pos += 1;
                Some(OpenStepTok::RParen)
            }
            b'=' => {
                self.pos += 1;
                Some(OpenStepTok::Eq)
            }
            b';' => {
                self.pos += 1;
                Some(OpenStepTok::Semi)
            }
            b',' => {
                self.pos += 1;
                Some(OpenStepTok::Comma)
            }
            b'"' => {
                self.pos += 1;
                let start = self.pos;
                let mut owned: Option<String> = None;
                let mut slice_start = start;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c == b'\\' && self.pos + 1 < self.bytes.len() {
                        let buf = owned.get_or_insert_with(|| String::with_capacity(32));
                        buf.push_str(&self.src[slice_start..self.pos]);
                        if let Some(ch) = self.src[self.pos + 1..].chars().next() {
                            match ch {
                                'n' => buf.push('\n'),
                                'r' => buf.push('\r'),
                                't' => buf.push('\t'),
                                '"' => buf.push('"'),
                                '\\' => buf.push('\\'),
                                other => buf.push(other),
                            }
                            self.pos += 1 + ch.len_utf8();
                        } else {
                            self.pos += 1;
                        }
                        slice_start = self.pos;
                        continue;
                    }
                    if c == b'"' {
                        let end = self.pos;
                        self.pos += 1;
                        return Some(OpenStepTok::Atom(match owned {
                            Some(mut buf) => {
                                buf.push_str(&self.src[slice_start..end]);
                                Cow::Owned(buf)
                            }
                            None => Cow::Borrowed(&self.src[start..end]),
                        }));
                    }
                    self.pos += 1;
                }
                // Unterminated quote: consume remaining text safely.
                let end = self.bytes.len();
                Some(OpenStepTok::Atom(match owned {
                    Some(mut buf) => {
                        buf.push_str(&self.src[slice_start..end]);
                        Cow::Owned(buf)
                    }
                    None => Cow::Borrowed(&self.src[start..end]),
                }))
            }
            b'<' => {
                // OpenStep hex data literal `<...>`
                let start = self.pos;
                self.pos += 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'>' {
                    self.pos += 1;
                }
                if self.pos < self.bytes.len() {
                    self.pos += 1;
                }
                Some(OpenStepTok::Atom(Cow::Borrowed(&self.src[start..self.pos])))
            }
            _ => {
                // Unquoted OpenStep atom (accepts alphanumeric, `_`, `-`, `.`, `/`, `$`, `+`, etc.)
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c.is_ascii_whitespace()
                        || matches!(c, b'{' | b'}' | b'(' | b')' | b'=' | b';' | b',' | b'"')
                    {
                        break;
                    }
                    if c == b'/'
                        && self.pos + 1 < self.bytes.len()
                        && matches!(self.bytes[self.pos + 1], b'/' | b'*')
                    {
                        break;
                    }
                    self.pos += 1;
                }
                Some(OpenStepTok::Atom(Cow::Borrowed(&self.src[start..self.pos])))
            }
        }
    }

    fn peek_token(&self) -> Option<OpenStepTok<'a>> {
        let mut clone = Self {
            src: self.src,
            bytes: self.bytes,
            pos: self.pos,
            depth_exceeded: self.depth_exceeded,
        };
        clone.next_token()
    }

    fn skip_balanced(&mut self, open: u8, close: u8) {
        let mut depth: usize = 1;
        while depth > 0 {
            if depth > MAX_OPENSTEP_NESTING_DEPTH {
                self.depth_exceeded = true;
                self.pos = self.bytes.len();
                break;
            }
            match self.next_token() {
                None => break,
                Some(OpenStepTok::LBrace) if open == b'{' => depth += 1,
                Some(OpenStepTok::RBrace) if close == b'}' => depth -= 1,
                Some(OpenStepTok::LParen) if open == b'(' => depth += 1,
                Some(OpenStepTok::RParen) if close == b')' => depth -= 1,
                _ => {}
            }
        }
    }

    fn skip_value(&mut self) {
        match self.next_token() {
            Some(OpenStepTok::LBrace) => self.skip_balanced(b'{', b'}'),
            Some(OpenStepTok::LParen) => self.skip_balanced(b'(', b')'),
            Some(OpenStepTok::Atom(_)) => {}
            _ => {}
        }
    }

    /// Scan an `XCBuildConfiguration`'s `buildSettings = { ... }` dictionary (after `{` has been
    /// consumed) and return `true` if any key or scalar/array value references CocoaPods settings.
    fn scan_build_settings_dict(&mut self) -> bool {
        let mut found = false;
        while let Some(tok) = self.next_token() {
            match tok {
                OpenStepTok::RBrace => break,
                OpenStepTok::Atom(key) => {
                    if is_cocoapods_setting_name(&key) {
                        found = true;
                    }
                    if matches!(self.peek_token(), Some(OpenStepTok::Eq)) {
                        let _ = self.next_token();
                    }
                    match self.next_token() {
                        Some(OpenStepTok::Atom(val)) => {
                            if is_cocoapods_setting_value(&val) {
                                found = true;
                            }
                        }
                        Some(OpenStepTok::LParen) => {
                            let mut arr_depth = 1usize;
                            while arr_depth > 0 {
                                if arr_depth > MAX_OPENSTEP_NESTING_DEPTH {
                                    self.depth_exceeded = true;
                                    self.pos = self.bytes.len();
                                    break;
                                }
                                match self.next_token() {
                                    None => break,
                                    Some(OpenStepTok::LParen) => arr_depth += 1,
                                    Some(OpenStepTok::RParen) => arr_depth -= 1,
                                    Some(OpenStepTok::Atom(elem))
                                        if is_cocoapods_setting_value(&elem) =>
                                    {
                                        found = true;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(OpenStepTok::LBrace) => self.skip_balanced(b'{', b'}'),
                        _ => {}
                    }
                    if matches!(self.peek_token(), Some(OpenStepTok::Semi)) {
                        let _ = self.next_token();
                    }
                }
                _ => {}
            }
        }
        found
    }
}

fn openstep_pbxproj_integrates_cocoapods(text: &str) -> Result<bool> {
    let mut lex = OpenStepLexer::new(text);

    // Advance to the root `{` dictionary.
    loop {
        match lex.next_token() {
            Some(OpenStepTok::LBrace) => break,
            None => return Ok(false),
            _ => {}
        }
    }

    let mut pod_xcconfig_ids: BTreeSet<String> = BTreeSet::new();
    let mut pod_product_ids: BTreeSet<String> = BTreeSet::new();
    let mut base_config_refs: Vec<String> = Vec::new();
    let mut build_file_refs: Vec<String> = Vec::new();

    while let Some(tok) = lex.next_token() {
        match tok {
            OpenStepTok::RBrace => break,
            OpenStepTok::Atom(root_key) => {
                if !matches!(lex.next_token(), Some(OpenStepTok::Eq)) {
                    continue;
                }
                if root_key.as_ref() != "objects" {
                    lex.skip_value();
                    if matches!(lex.peek_token(), Some(OpenStepTok::Semi)) {
                        let _ = lex.next_token();
                    }
                    continue;
                }
                if !matches!(lex.next_token(), Some(OpenStepTok::LBrace)) {
                    continue;
                }

                // Inside `objects = { ... }`: parse every `<obj_id> = { ... };`.
                while let Some(otok) = lex.next_token() {
                    match otok {
                        OpenStepTok::RBrace => break,
                        OpenStepTok::Atom(obj_id) => {
                            if !matches!(lex.next_token(), Some(OpenStepTok::Eq)) {
                                continue;
                            }
                            if !matches!(lex.next_token(), Some(OpenStepTok::LBrace)) {
                                continue;
                            }
                            let mut isa: Option<String> = None;
                            let mut name: Option<String> = None;
                            let mut path: Option<String> = None;
                            let mut file_ref: Option<String> = None;
                            let mut base_cfg: Option<String> = None;
                            let mut base_cfg_rel: Option<String> = None;
                            let mut has_pods_build_setting = false;

                            while let Some(ftok) = lex.next_token() {
                                match ftok {
                                    OpenStepTok::RBrace => break,
                                    OpenStepTok::Atom(field) => {
                                        if !matches!(lex.next_token(), Some(OpenStepTok::Eq)) {
                                            continue;
                                        }
                                        if field.as_ref() == "buildSettings" {
                                            if matches!(lex.peek_token(), Some(OpenStepTok::LBrace))
                                            {
                                                let _ = lex.next_token();
                                                if lex.scan_build_settings_dict() {
                                                    has_pods_build_setting = true;
                                                }
                                            } else {
                                                lex.skip_value();
                                            }
                                        } else {
                                            match lex.next_token() {
                                                Some(OpenStepTok::Atom(val)) => {
                                                    match field.as_ref() {
                                                        "isa" => isa = Some(val.into_owned()),
                                                        "name" => name = Some(val.into_owned()),
                                                        "path" => path = Some(val.into_owned()),
                                                        "fileRef" => {
                                                            file_ref = Some(val.into_owned())
                                                        }
                                                        "baseConfigurationReference" => {
                                                            base_cfg = Some(val.into_owned())
                                                        }
                                                        "baseConfigurationReferenceRelativePath" => {
                                                            base_cfg_rel = Some(val.into_owned())
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                                Some(OpenStepTok::LBrace) => {
                                                    lex.skip_balanced(b'{', b'}');
                                                }
                                                Some(OpenStepTok::LParen) => {
                                                    lex.skip_balanced(b'(', b')');
                                                }
                                                _ => {}
                                            }
                                        }
                                        if matches!(lex.peek_token(), Some(OpenStepTok::Semi)) {
                                            let _ = lex.next_token();
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            if matches!(lex.peek_token(), Some(OpenStepTok::Semi)) {
                                let _ = lex.next_token();
                            }

                            match isa.as_deref() {
                                Some("PBXFileReference") => {
                                    let n = name.as_deref().unwrap_or("");
                                    let p = path.as_deref().unwrap_or("");
                                    if is_cocoapods_xcconfig_path(n)
                                        || is_cocoapods_xcconfig_path(p)
                                    {
                                        pod_xcconfig_ids.insert(obj_id.as_ref().to_string());
                                    }
                                    if is_cocoapods_product_path(n) || is_cocoapods_product_path(p)
                                    {
                                        pod_product_ids.insert(obj_id.as_ref().to_string());
                                    }
                                }
                                Some("PBXShellScriptBuildPhase") => {
                                    if name.as_deref().is_some_and(is_cocoapods_script_phase_name) {
                                        return Ok(true);
                                    }
                                }
                                Some("PBXBuildFile") => {
                                    if let Some(fref) = file_ref {
                                        build_file_refs.push(fref);
                                    }
                                }
                                Some("XCBuildConfiguration") => {
                                    if has_pods_build_setting {
                                        return Ok(true);
                                    }
                                    if let Some(bref) = base_cfg {
                                        base_config_refs.push(bref);
                                    }
                                    if base_cfg_rel
                                        .as_deref()
                                        .is_some_and(is_cocoapods_xcconfig_path)
                                    {
                                        return Ok(true);
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
                if matches!(lex.peek_token(), Some(OpenStepTok::Semi)) {
                    let _ = lex.next_token();
                }
            }
            _ => {}
        }
    }

    if lex.depth_exceeded {
        bail!(
            "OpenStep pbxproj exceeds maximum nesting depth ({MAX_OPENSTEP_NESTING_DEPTH}); failing closed"
        );
    }

    Ok(base_config_refs
        .iter()
        .any(|bref| pod_xcconfig_ids.contains(bref.as_str()))
        || build_file_refs
            .iter()
            .any(|fref| pod_product_ids.contains(fref.as_str())))
}

fn is_ruby_block_marker(raw_line: &str, marker: &str) -> bool {
    let Some(rest) = raw_line.strip_prefix(marker) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_whitespace())
}

fn parse_podfile_explicit_projects_str(text: &str) -> Vec<String> {
    let mut projects = Vec::new();
    let mut in_ruby_block_comment = false;

    for raw_line in text.lines() {
        // Ruby `=begin` / `=end` block comments must start at column 0.
        if in_ruby_block_comment {
            if is_ruby_block_marker(raw_line, "=end") {
                in_ruby_block_comment = false;
            }
            continue;
        }
        if is_ruby_block_marker(raw_line, "=begin") {
            in_ruby_block_comment = true;
            continue;
        }

        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix("project") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '(') {
            continue;
        }
        let rest = rest.trim_start().trim_start_matches('(').trim_start();
        let (quote, after_q) = if let Some(s) = rest.strip_prefix('\'') {
            ('\'', s)
        } else if let Some(s) = rest.strip_prefix('"') {
            ('"', s)
        } else {
            // Dynamic Ruby expression (e.g. `project app_name`): fail closed.
            return Vec::new();
        };
        let Some(end) = after_q.find(quote) else {
            return Vec::new();
        };
        let raw_proj = after_q[..end].trim();
        // Ruby string interpolation inside double-quoted strings makes target selection dynamic:
        // fail closed so sibling Podfile exemption never triggers on computed project names.
        if quote == '"' && raw_proj.contains("#{") {
            return Vec::new();
        }
        if raw_proj.is_empty() {
            continue;
        }
        let norm = raw_proj.replace('\\', "/");
        let leaf = norm.rsplit('/').next().unwrap_or(&norm);
        let stem = leaf.strip_suffix(".xcodeproj").unwrap_or(leaf).trim();
        if !stem.is_empty()
            && !projects
                .iter()
                .any(|p: &String| p.eq_ignore_ascii_case(stem))
        {
            projects.push(stem.to_string());
        }
    }
    projects
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn ignores_orphan_libpods_file_ref_and_detects_active_cocoapods_integration() {
        // Mirrors FLEXample-SPM.xcodeproj: orphan PBXFileReference for libPods-FLEXample.a in a
        // group, zero PBXBuildFile referencing it, zero Pods xcconfig, zero [CP] script phases.
        let spm_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {
		BBD699DDBAC5A16D8CFD39AC /* libPods-FLEXample.a */ = {isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-FLEXample.a"; sourceTree = BUILT_PRODUCTS_DIR; };
		GRP = {
			isa = PBXGroup;
			children = (
				BBD699DDBAC5A16D8CFD39AC /* libPods-FLEXample.a */,
			);
		};
		C35F0EF2 /* XCRemoteSwiftPackageReference "Reflex" */ = {
			isa = XCRemoteSwiftPackageReference;
		};
	};
	rootObject = ROOT;
}
"#;
        assert!(!openstep_pbxproj_integrates_cocoapods(spm_pbx).unwrap());

        // Active PBXBuildFile linking libPods-FLEXample.a -> true.
        let with_build_file = spm_pbx.replace(
            "\t};\n\trootObject = ROOT;",
            "\t\tA9D70EC6 = {isa = PBXBuildFile; fileRef = BBD699DDBAC5A16D8CFD39AC /* libPods-FLEXample.a */; };\n\t};\n\trootObject = ROOT;",
        );
        assert!(openstep_pbxproj_integrates_cocoapods(&with_build_file).unwrap());

        // Active Pods xcconfig baseConfigurationReference -> true.
        let with_xcconfig = r#"// !$*UTF8*$!
{
	objects = {
		92E1E1EE /* Pods-App.debug.xcconfig */ = {isa = PBXFileReference; name = "Pods-App.debug.xcconfig"; path = "Target Support Files/Pods-App/Pods-App.debug.xcconfig"; sourceTree = "<group>"; };
		CFG = {
			isa = XCBuildConfiguration;
			baseConfigurationReference = 92E1E1EE /* Pods-App.debug.xcconfig */;
			name = Debug;
		};
	};
}
"#;
        assert!(openstep_pbxproj_integrates_cocoapods(with_xcconfig).unwrap());

        // Active [CP] script build phase -> true.
        let with_cp_phase = r#"// !$*UTF8*$!
{
	objects = {
		FC7B42D1 = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Check Pods Manifest.lock";
			shellScript = "echo ok";
		};
	};
}
"#;
        assert!(openstep_pbxproj_integrates_cocoapods(with_cp_phase).unwrap());
    }

    #[test]
    fn handles_openstep_multiline_strings_comments_hyphenated_ids_and_quoted_comment_tokens() {
        // Multi-line block comment & multi-line string containing `}` and `= {` must not break
        // state, hyphenated/dotted IDs (`F-PODS-1`, `cfg.debug.1`) and next-line `{` must parse,
        // and `/* ... */` inside a quoted path must not be stripped.
        let tricky = r#"// !$*UTF8*$!
{
	objects = {
		/* Multi-line comment with fake closing braces:
		   };
		   FAKE = { isa = PBXShellScriptBuildPhase; name = "[CP] Fake"; };
		*/
		"PH-USER-1" =
		{
			"isa" = "PBXShellScriptBuildPhase";
			"name" = "Run Lint";
			"shellScript" = "echo 'hello\n};\nPODS_ROOT\n'";
		};
		F-PODS-1
		=
		{
			isa = PBXFileReference;
			path = "a/*not-a-comment*/Target Support Files/Pods-App/Pods-App.debug.xcconfig";
		};
		cfg.debug.1 =
		{
			isa = XCBuildConfiguration;
			baseConfigurationReference = F-PODS-1;
			name = Debug;
		};
	};
}
"#;
        assert!(openstep_pbxproj_integrates_cocoapods(tricky).unwrap());

        // Same file without the Pods xcconfig reference (only fake PODS_ROOT inside shellScript
        // string and fake [CP] inside multi-line block comment) must return false!
        let clean = r#"// !$*UTF8*$!
{
	objects = {
		/* Multi-line comment:
		   };
		   FAKE = { isa = PBXShellScriptBuildPhase; name = "[CP] Fake"; };
		*/
		"PH-USER-1" =
		{
			"isa" = "PBXShellScriptBuildPhase";
			"name" = "Run Lint";
			"shellScript" = "echo 'hello\n};\nPODS_ROOT\n'";
		};
		F-OTHER-1 = { isa = PBXFileReference; path = "App.swift"; };
	};
}
"#;
        assert!(!openstep_pbxproj_integrates_cocoapods(clean).unwrap());
    }

    #[test]
    fn parses_podfile_explicit_projects_skips_ruby_begin_end_and_rejects_interpolation() {
        let podfile = r#"
platform :ios, '13.0'
# project 'CommentedOut'
=begin
project 'InsideBlockComment'
=end
target 'FLEXample' do
  project 'FLEXample-Cocoapods'
  project("Nested/SubApp.xcodeproj")
  pod 'FLEX', :path => '../'
end
"#;
        assert_eq!(
            parse_podfile_explicit_projects_str(podfile),
            vec!["FLEXample-Cocoapods".to_string(), "SubApp".to_string()]
        );
        assert!(parse_podfile_explicit_projects_str(
            "platform :ios, '17.0'\ntarget 'App' do\nend\n"
        )
        .is_empty());
        // Ruby string interpolation fails closed (returns empty so exemption never triggers).
        assert!(parse_podfile_explicit_projects_str(
            "platform :ios, '17.0'\nproject \"#{ENV['APP_PROJ']}\"\n"
        )
        .is_empty());
        // Dynamic Ruby variable fails closed.
        assert!(
            parse_podfile_explicit_projects_str("platform :ios, '17.0'\nproject app_proj\n")
                .is_empty()
        );
    }

    #[test]
    fn handles_multiline_openstep_file_ref_and_build_file_with_nested_settings() {
        let multiline_linked = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {
		F_POD = {
			isa = PBXFileReference;
			explicitFileType = archive.ar;
			path = "libPods-MyApp.a";
			sourceTree = BUILT_PRODUCTS_DIR;
		};
		BF_POD = {
			isa = PBXBuildFile;
			fileRef = F_POD /* libPods-MyApp.a */;
			settings = {
				ATTRIBUTES = (Weak, );
			};
		};
	};
	rootObject = ROOT;
}
"#;
        assert!(openstep_pbxproj_integrates_cocoapods(multiline_linked).unwrap());

        let multiline_orphan = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {
		F_POD = {
			isa = PBXFileReference;
			explicitFileType = archive.ar;
			path = "libPods-MyApp.a";
			sourceTree = BUILT_PRODUCTS_DIR;
		};
	};
	rootObject = ROOT;
}
"#;
        assert!(!openstep_pbxproj_integrates_cocoapods(multiline_orphan).unwrap());
    }

    #[test]
    fn xml_plist_pbxproj_and_symlink_rejection() {
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("XmlApp.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>objects</key><dict>
  <key>P1</key><dict>
    <key>isa</key><string>PBXShellScriptBuildPhase</string>
    <key>name</key><string>[CP] Embed Pods Frameworks</string>
  </dict>
</dict>
</dict></plist>"#;
        fs::write(xp.join("project.pbxproj"), xml).unwrap();
        assert!(xcodeproj_integrates_cocoapods(&xp).unwrap());

        #[cfg(unix)]
        {
            let link_xp = td.path().join("LinkApp.xcodeproj");
            fs::create_dir_all(&link_xp).unwrap();
            std::os::unix::fs::symlink(xp.join("project.pbxproj"), link_xp.join("project.pbxproj"))
                .unwrap();
            assert!(xcodeproj_integrates_cocoapods(&link_xp).is_err());
        }
    }

    #[test]
    fn openstep_lexer_handles_utf8_escapes_lossy_bytes_eof_and_block_comment_before_rbrace() {
        // Multi-byte UTF-8 escaped sequences inside quoted string must never panic on char boundary.
        let utf8_esc = r#"// !$*UTF8*$!
{
	objects = {
		P1 = {
			isa = PBXShellScriptBuildPhase;
			name = "Run Script";
			shellScript = "echo \é \中";
		};
		P2 = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Embed Pods Frameworks";
		};
	};
}"#;
        assert!(openstep_pbxproj_integrates_cocoapods(utf8_esc).unwrap());

        // Invalid UTF-8 bytes decoded via String::from_utf8_lossy (`\` followed by U+FFFD) must not panic.
        let lossy_raw = b"{ objects = { P1 = { isa = PBXShellScriptBuildPhase; shellScript = \"\\\xff\"; }; }; }";
        let lossy_text = String::from_utf8_lossy(lossy_raw);
        assert!(!openstep_pbxproj_integrates_cocoapods(&lossy_text).unwrap());

        // Trailing lone backslash at EOF and unclosed string with escape must not panic.
        assert!(!openstep_pbxproj_integrates_cocoapods(
            "{ objects = { P1 = { shellScript = \"abc\\"
        )
        .unwrap());
        assert!(!openstep_pbxproj_integrates_cocoapods(
            "{ objects = { P1 = { shellScript = \"abc\\n"
        )
        .unwrap());

        // `/* end */}` immediately before EOF without trailing newline must preserve `}`.
        let mut lex = OpenStepLexer::new("{ /* end */}");
        assert_eq!(lex.next_token(), Some(OpenStepTok::LBrace));
        assert_eq!(lex.next_token(), Some(OpenStepTok::RBrace));
        assert_eq!(lex.next_token(), None);

        // Same EOF block comment immediately before closing `}` inside an actual pbxproj object.
        let eof_comment_pbx =
            "{ objects = { P1 = { isa = PBXShellScriptBuildPhase; name = \"[CP] Check\"; /* end */}; }; }";
        assert!(openstep_pbxproj_integrates_cocoapods(eof_comment_pbx).unwrap());
    }

    #[test]
    fn excessive_openstep_nesting_depth_fails_closed() {
        let open = "{ ".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
        let close = " }".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
        let deep_top = format!(
            "{{ junk = {open}a = 1;{close}; objects = {{ P1 = {{ isa = PBXShellScriptBuildPhase; name = \"[CP] Pods\"; }}; }}; }}"
        );
        let err = openstep_pbxproj_integrates_cocoapods(&deep_top).expect_err(
            "deeply nested OpenStep value must fail closed instead of returning Ok(false)",
        );
        assert!(
            err.to_string().contains("maximum nesting depth"),
            "unexpected error: {err}"
        );

        let arr_open = "( ".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
        let arr_close = " )".repeat(MAX_OPENSTEP_NESTING_DEPTH + 4);
        let deep_arr = format!(
            "{{ objects = {{ C1 = {{ isa = XCBuildConfiguration; buildSettings = {{ FOO = {arr_open}bar{arr_close}; }}; }}; }}; }}"
        );
        assert!(
            openstep_pbxproj_integrates_cocoapods(&deep_arr).is_err(),
            "deeply nested buildSettings array must fail closed"
        );
    }
}
