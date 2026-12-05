use super::*;
use crate::pbxproj_build::{display_rel, finish_checked_output_limited, unique_cache_tmp_path};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, UNIX_EPOCH};
use xcloom_core::config::ApplePlatform;
use xcloom_core::process_guard::{CancelToken, WaitLimits};
use xcloom_sign::{sign_macho_file_pure, PureSignOptions, SigningMaterial};

fn default_true_hot() -> bool {
    true
}

/// Persisted metadata for a Swift target compiled by `build_macos_direct`, enabling sub-second
/// multi-file content-hashed `.dylib` hot patches via `xcloom hot --local --engine direct`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectHotTargetEntry {
    pub target_name: String,
    pub module_name: String,
    pub triple: String,
    pub platform: String,
    pub min_os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_version: Option<String>,
    pub is_appex: bool,
    #[serde(default)]
    pub application_extension_api_only: bool,
    #[serde(default)]
    pub is_local_spm: bool,
    #[serde(default = "default_true_hot")]
    pub enable_testability: bool,
    /// `true` only when the target was compiled with `-enable-implicit-dynamic` (and linked with
    /// `-Wl,-interposable`) so dynamic replacement `_TX` slots exist in the running binary.
    #[serde(default)]
    pub hot_ready: bool,
    pub swift_files_rel: Vec<String>,
    pub extra_generated_swift: Vec<PathBuf>,
    pub base_flags: Vec<String>,
    pub header_dirs: Vec<PathBuf>,
    pub bridging_header: Option<PathBuf>,
    pub dep_swiftmodule_dirs: Vec<PathBuf>,
    pub dep_modulemaps: Vec<PathBuf>,
    pub app_bundle_path: PathBuf,
    pub executable_path: PathBuf,
    #[serde(default)]
    pub inc_dir: Option<PathBuf>,
    #[serde(default)]
    pub dep_search_args: Vec<String>,
    #[serde(default)]
    pub header_and_bridge_args: Vec<String>,
    #[serde(default)]
    pub target_source_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub dir_swift_snapshot_rel: Vec<String>,
    #[serde(default)]
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub stored_props_by_file: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// Persisted index written to `<work_dir>/hot-index.json` by `build_macos_direct`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectHotIndex {
    pub version: u32,
    pub source_root: PathBuf,
    pub developer_dir: PathBuf,
    pub sdk_path: PathBuf,
    #[serde(default)]
    pub sdk_version: String,
    #[serde(default)]
    pub default_platform: String,
    pub shared_module_cache: PathBuf,
    pub targets: Vec<DirectHotTargetEntry>,
}

/// Options for compiling edited Swift file(s) into a signed content-hashed `.dylib` hot patch.
/// When `file_path` is empty (`PathBuf::new()`), all modified `.swift` files since the indexed
/// build are detected automatically.
#[derive(Clone)]
pub struct DirectHotPatchOptions {
    pub work_dir: PathBuf,
    pub file_path: PathBuf,
    pub scheme_or_target: Option<String>,
    pub platform: Option<String>,
    pub out_dylib: Option<PathBuf>,
    pub developer_dir: Option<PathBuf>,
    pub team_id: String,
    pub signing_material: SigningMaterial,
    /// Cancellation and scheduling for the compiler and linker children of this patch.
    pub run: HotRunControl,
}

/// How a hot patch runs its compiler and linker children. With a [`Self::cancel`] token every
/// child starts in its own process group, so canceling kills `swift-frontend` together with the
/// `swift-plugin-server` it started, and `clang` together with `ld`; the token is also checked
/// before every spawn and before code signing, and a canceled patch fails with
/// [`xcloom_core::process_guard::Canceled`], leaving `hot-index.json` and the published dylibs
/// as they were. Without a token the children stay in the caller's process group, so a plain
/// `xcloom hot` still stops on the terminal's Ctrl-C. Either way a child that runs past
/// [`HOT_CHILD_TIMEOUT`] is killed and the patch fails.
#[derive(Debug, Clone, Default)]
pub struct HotRunControl {
    pub cancel: Option<CancelToken>,
    /// `setpriority(2)` increment for the children (`0` keeps the caller's priority).
    pub nice: i32,
    /// Return Swift files this patch is the first to compile in
    /// [`DirectHotPatchResult::pending_index_additions`] instead of recording them in
    /// `hot-index.json`. The caller records them with [`commit_hot_index_additions`] once the
    /// patch is applied. A file recorded but never applied (a patch dropped after a newer edit,
    /// a failed push) would count as unchanged and be left out of later patches.
    pub defer_index_additions: bool,
    /// Test hook called at each cancellation point with its stage name.
    #[cfg(test)]
    pub(crate) on_stage: Option<fn(&str, &CancelToken)>,
}

/// A Swift file a hot patch compiled before `hot-index.json` listed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotIndexAddition {
    pub target_name: String,
    pub platform: String,
    pub rel: String,
    pub hash: String,
    pub stored_props: BTreeMap<String, Vec<String>>,
}

/// Record `additions` (from [`DirectHotPatchResult::pending_index_additions`]) in
/// `<work_dir>/hot-index.json`, so later patches treat those files as part of the baseline.
pub fn commit_hot_index_additions(work_dir: &Path, additions: &[HotIndexAddition]) -> Result<()> {
    if additions.is_empty() {
        return Ok(());
    }
    let index_path = work_dir.join("hot-index.json");
    let mut index: DirectHotIndex = serde_json::from_str(
        &fs::read_to_string(&index_path)
            .with_context(|| format!("reading {}", index_path.display()))?,
    )
    .with_context(|| format!("parsing {}", index_path.display()))?;
    if apply_index_additions(&mut index, additions) {
        save_hot_index_if_changed(&index_path, &index)?;
    }
    Ok(())
}

fn apply_index_additions(index: &mut DirectHotIndex, additions: &[HotIndexAddition]) -> bool {
    let mut changed = false;
    for add in additions {
        let Some(target) = index.targets.iter_mut().find(|t| {
            t.target_name == add.target_name && t.platform.eq_ignore_ascii_case(&add.platform)
        }) else {
            continue;
        };
        for list in [
            &mut target.swift_files_rel,
            &mut target.dir_swift_snapshot_rel,
        ] {
            if !list.iter().any(|r| r == &add.rel) {
                list.push(add.rel.clone());
                list.sort();
            }
        }
        target.file_hashes.insert(add.rel.clone(), add.hash.clone());
        target
            .stored_props_by_file
            .insert(add.rel.clone(), add.stored_props.clone());
        changed = true;
    }
    changed
}

/// A child still running after this long gets a parent-death watchdog on its process group.
const HOT_CHILD_GUARD_AFTER: Duration = Duration::from_secs(2);

/// A hot-patch compiler or linker child still running after this long is killed and the patch
/// fails, so a wedged compiler cannot hold a session (or `--once`) forever.
pub const HOT_CHILD_TIMEOUT: Duration = Duration::from_secs(300);

impl HotRunControl {
    fn reach(&self, _stage: &str) {
        #[cfg(test)]
        if let (Some(hook), Some(cancel)) = (self.on_stage, &self.cancel) {
            hook(_stage, cancel);
        }
    }

    pub(super) fn limits(&self) -> WaitLimits {
        let own_group = self.cancel.is_some();
        WaitLimits {
            timeout: Some(HOT_CHILD_TIMEOUT),
            cancel: self.cancel.clone(),
            own_process_group: own_group,
            nice: self.nice,
            parent_death_guard_after: own_group.then_some(HOT_CHILD_GUARD_AFTER),
        }
    }
}

/// Structured result of `build_direct_hot_dylib`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectHotPatchResult {
    pub engine: String,
    pub module_name: String,
    pub target_name: String,
    pub source_file: PathBuf,
    #[serde(default)]
    pub compiled_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refreshed_modules: Vec<String>,
    #[serde(default)]
    pub requires_full_rebuild: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_reason: Option<String>,
    /// Whether every compiled target in `hot-index.json` was built with hot-reload dynamic
    /// dispatch flags (`-enable-implicit-dynamic` / `-Wl,-interposable`).
    #[serde(default)]
    pub hot_ready: bool,
    #[serde(default)]
    pub patch_sha12: String,
    /// Swift files first compiled by this patch, not yet in `hot-index.json` (only with
    /// [`HotRunControl::defer_index_additions`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_index_additions: Vec<HotIndexAddition>,
    #[serde(default)]
    pub install_name: String,
    pub dylib_path: PathBuf,
    pub dylib_bytes: u64,
    pub platform: String,
    pub triple: String,
    pub compile_ms: u64,
    pub link_ms: u64,
    pub sign_ms: u64,
    pub total_ms: u64,
    pub total_seconds: f64,
}

pub(super) struct DirectHotTargetBuildSpec<'a> {
    pub(super) target_name: &'a str,
    pub(super) module_name: &'a str,
    pub(super) triple: &'a str,
    pub(super) tc: &'a MacosDirectToolchain,
    pub(super) min_os: &'a str,
    pub(super) is_appex: bool,
    pub(super) application_extension_api_only: bool,
    pub(super) is_local_spm: bool,
    pub(super) enable_testability: bool,
    pub(super) source_root: &'a Path,
    pub(super) target_source_dirs: Vec<PathBuf>,
    pub(super) swift_files_rel: Vec<String>,
    pub(super) extra_generated_swift: Vec<PathBuf>,
    pub(super) base_flags: Vec<String>,
    pub(super) header_dirs: Vec<PathBuf>,
    pub(super) bridging_header: Option<PathBuf>,
    pub(super) dep_swiftmodule_dirs: Vec<PathBuf>,
    pub(super) dep_modulemaps: Vec<PathBuf>,
    pub(super) app_bundle_path: PathBuf,
    pub(super) executable_path: PathBuf,
    pub(super) inc_dir: Option<PathBuf>,
    pub(super) dep_search_args: Vec<String>,
    pub(super) header_and_bridge_args: Vec<String>,
    pub(super) stat_cache: Option<&'a StatHashCache>,
    pub(super) cache_dir: Option<&'a Path>,
}

fn collect_swift_files_in_dirs(dirs: &[PathBuf], source_root: &Path) -> Vec<String> {
    use rayon::prelude::*;
    fn walk(dir: &Path, source_root: &Path, set: &mut BTreeSet<String>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                if fname.ends_with(".xcassets")
                    || fname.ends_with(".bundle")
                    || fname.ends_with(".xcodeproj")
                {
                    continue;
                }
                walk(&p, source_root, set);
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
            {
                set.insert(display_rel(&p, source_root));
            }
        }
    }
    // Prune nested subdirectories already covered by an ancestor in `dirs` so multi-level trees
    // are never walked multiple times.
    let mut sorted_dirs: Vec<&PathBuf> = dirs.iter().collect();
    sorted_dirs.sort_by_key(|d| d.components().count());
    let mut minimal_dirs: Vec<&PathBuf> = Vec::with_capacity(sorted_dirs.len());
    for d in sorted_dirs {
        if !minimal_dirs.iter().any(|anc| d.starts_with(anc)) {
            minimal_dirs.push(d);
        }
    }
    let parts: Vec<BTreeSet<String>> = minimal_dirs
        .par_iter()
        .map(|d| {
            let mut local = BTreeSet::new();
            walk(d, source_root, &mut local);
            local
        })
        .collect();
    let mut set = BTreeSet::new();
    for p in parts {
        set.extend(p);
    }
    set.into_iter().collect()
}

/// Skip a Swift string literal (normal, multiline `"""..."""`, or raw `#"..."#` / `#"""..."""#`)
/// including arbitrarily nested string interpolations `\(dict["a"])` / `\#(...)`, preserving
/// newlines and emitting `""` at top level so type classification still sees a String literal.
fn skip_swift_string_literal_for_layout(
    bytes: &[u8],
    start: usize,
    out: &mut Vec<u8>,
    emit_quotes: bool,
) -> usize {
    let mut i = start;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        if emit_quotes {
            out.extend_from_slice(&bytes[start..i]);
        }
        return i;
    }
    let is_multiline = bytes.get(i..i + 3) == Some(b"\"\"\"");
    i += if is_multiline { 3 } else { 1 };
    if emit_quotes {
        out.extend_from_slice(b"\"\"");
    }

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let after_bs = i + 1;
            let has_hash_match = after_bs + hashes <= bytes.len()
                && bytes[after_bs..after_bs + hashes]
                    .iter()
                    .all(|&b| b == b'#');
            if has_hash_match {
                let after_hashes = after_bs + hashes;
                if bytes.get(after_hashes) == Some(&b'(') {
                    // Balanced string interpolation `\( ... )` or `\#( ... )` which may contain
                    // nested quotes, raw strings, comments, or nested interpolations.
                    i = after_hashes + 1;
                    let mut p_depth = 1usize;
                    let mut blk_depth = 0usize;
                    while i < bytes.len() && p_depth > 0 {
                        let b = bytes[i];
                        let next = bytes.get(i + 1).copied();
                        if blk_depth > 0 {
                            if b == b'/' && next == Some(b'*') {
                                blk_depth += 1;
                                i += 2;
                            } else if b == b'*' && next == Some(b'/') {
                                blk_depth -= 1;
                                i += 2;
                            } else {
                                if b == b'\n' {
                                    out.push(b'\n');
                                }
                                i += 1;
                            }
                            continue;
                        }
                        if b == b'/' && next == Some(b'/') {
                            i += 2;
                            while i < bytes.len() && bytes[i] != b'\n' {
                                i += 1;
                            }
                            continue;
                        }
                        if b == b'/' && next == Some(b'*') {
                            blk_depth = 1;
                            i += 2;
                            continue;
                        }
                        if b == b'"' {
                            i = skip_swift_string_literal_for_layout(bytes, i, out, false);
                            continue;
                        }
                        if b == b'#' {
                            let mut h = i;
                            while h < bytes.len() && bytes[h] == b'#' {
                                h += 1;
                            }
                            if bytes.get(h) == Some(&b'"') {
                                i = skip_swift_string_literal_for_layout(bytes, i, out, false);
                                continue;
                            }
                        }
                        match b {
                            b'(' => p_depth += 1,
                            b')' => p_depth -= 1,
                            b'\n' => out.push(b'\n'),
                            _ => {}
                        }
                        i += 1;
                    }
                    continue;
                }
                if after_hashes < bytes.len() {
                    if bytes[after_hashes] == b'\n' {
                        out.push(b'\n');
                    }
                    i = after_hashes + 1;
                    continue;
                }
                i = after_hashes;
                continue;
            }
            i += 1;
            continue;
        }

        if is_multiline {
            if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                let after_q = i + 3;
                if after_q + hashes <= bytes.len()
                    && bytes[after_q..after_q + hashes].iter().all(|&b| b == b'#')
                {
                    return after_q + hashes;
                }
            }
        } else if bytes[i] == b'"' {
            let after_q = i + 1;
            if after_q + hashes <= bytes.len()
                && bytes[after_q..after_q + hashes].iter().all(|&b| b == b'#')
            {
                return after_q + hashes;
            }
        }

        if bytes[i] == b'\n' {
            out.push(b'\n');
        }
        i += 1;
    }
    i
}

/// Scrub Swift comments and string literal contents while preserving braces `{}` and newlines so
/// nominal `struct`/`class`/`actor` stored-property extraction is unaffected by comments/strings.
/// Correctly handles raw strings (`#"..."#`, `##"..."##`), multiline strings (`"""..."""`), and
/// nested quotes inside string interpolations (`"\(dict["a"])"`).
fn scrub_swift_for_layout_scan(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        if block_depth > 0 {
            if b == b'/' && next == Some(b'*') {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && next == Some(b'/') {
                block_depth -= 1;
                out.push(b' ');
                i += 2;
            } else {
                if b == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == Some(b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'"' {
            i = skip_swift_string_literal_for_layout(bytes, i, &mut out, true);
            continue;
        }
        if b == b'#' {
            let mut h = i;
            while h < bytes.len() && bytes[h] == b'#' {
                h += 1;
            }
            if bytes.get(h) == Some(&b'"') {
                i = skip_swift_string_literal_for_layout(bytes, i, &mut out, true);
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_swift_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn next_swift_token(s: &str, mut pos: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }
    if is_swift_ident_char(bytes[pos]) || bytes[pos] == b'@' {
        let start = pos;
        pos += 1;
        while pos < bytes.len() && is_swift_ident_char(bytes[pos]) {
            pos += 1;
        }
        Some((&s[start..pos], pos))
    } else {
        let ch_len = s[pos..].chars().next().map(char::len_utf8).unwrap_or(1);
        Some((&s[pos..pos + ch_len], pos + ch_len))
    }
}

fn is_abi_relevant_type_attr(tok: &str) -> bool {
    matches!(tok, "@Observable" | "@Model")
}

fn is_abi_relevant_prop_attr(tok: &str) -> bool {
    matches!(
        tok,
        "@Observable"
            | "@Model"
            | "@State"
            | "@Binding"
            | "@StateObject"
            | "@ObservedObject"
            | "@Environment"
            | "@EnvironmentObject"
            | "@AppStorage"
            | "@SceneStorage"
            | "@Published"
            | "@ObservationIgnored"
            | "@FocusState"
            | "@Query"
            | "@Bindable"
            | "@ScaledMetric"
            | "@FetchRequest"
            | "@SectionedFetchRequest"
    )
}

fn find_matching_delim(s: &str, open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&open) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn split_top_level_byte(s: &str, delim: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut p_depth = 0usize;
    let mut b_depth = 0usize;
    let mut c_depth = 0usize;
    let mut a_depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => p_depth += 1,
            b')' => p_depth = p_depth.saturating_sub(1),
            b'[' => b_depth += 1,
            b']' => b_depth = b_depth.saturating_sub(1),
            b'{' => c_depth += 1,
            b'}' => c_depth = c_depth.saturating_sub(1),
            b'<' if p_depth == 0 && b_depth == 0 && c_depth == 0 => a_depth += 1,
            b'>' if p_depth == 0 && b_depth == 0 && c_depth == 0 && a_depth > 0 => a_depth -= 1,
            x if x == delim && p_depth == 0 && b_depth == 0 && c_depth == 0 && a_depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn is_swift_numeric_literal(raw: &str) -> Option<&'static str> {
    let s = raw.trim().trim_start_matches(['+', '-']).trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_digit() {
        return None;
    }
    if s.contains("..") {
        return None;
    }
    if let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex_body.is_empty() {
            return None;
        }
        let valid = hex_body
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'_' | b'.' | b'p' | b'P' | b'+' | b'-'));
        if !valid {
            return None;
        }
        return if hex_body.contains(['.', 'p', 'P']) {
            Some("Double")
        } else {
            Some("Int")
        };
    }
    if let Some(bin_body) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        return (!bin_body.is_empty() && bin_body.bytes().all(|b| matches!(b, b'0' | b'1' | b'_')))
            .then_some("Int");
    }
    if let Some(oct_body) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        return (!oct_body.is_empty() && oct_body.bytes().all(|b| matches!(b, b'0'..=b'7' | b'_')))
            .then_some("Int");
    }
    let valid = s
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'e' | b'E' | b'+' | b'-'));
    if !valid {
        return None;
    }
    if s.contains(['.', 'e', 'E']) {
        Some("Double")
    } else {
        Some("Int")
    }
}

/// Classify the static inferred type of an unannotated Swift stored-property initializer (already
/// stripped of string contents and comments by [`scrub_swift_for_layout_scan`]) so literal default
/// edits (`var title = "Hello"` -> `"World"`, `var n = 1` -> `2`, `Color(red: 0.1)` -> `0.9`) stay
/// hot-patchable while type changes (`1` -> `"one"`, `1` -> `1.5`, `[Int]()` -> `[String]()`)
/// trigger a full rebuild.
fn classify_swift_initializer_type(raw_init: &str) -> String {
    fn norm(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    let mut s = raw_init.trim();
    if let Some(rest) = s.strip_prefix('=') {
        s = rest.trim();
    }
    s = s.trim_end_matches(';').trim();
    if s.is_empty() {
        return "empty".to_string();
    }

    // Strip redundant outer parens `(expr)` when not a tuple.
    while s.starts_with('(') {
        if let Some(end) = find_matching_delim(s, 0, b'(', b')')
            && end + 1 == s.len()
        {
            let inner = s[1..end].trim();
            let parts = split_top_level_byte(inner, b',');
            if parts.len() == 1 {
                s = inner;
                continue;
            }
        }
        break;
    }

    // Check top-level explicit type cast `expr as Type` / `as? Type` / `as! Type`.
    {
        let bytes = s.as_bytes();
        let mut p = 0usize;
        let mut b = 0usize;
        let mut c = 0usize;
        let mut idx = 0usize;
        while idx + 2 < bytes.len() {
            match bytes[idx] {
                b'(' => p += 1,
                b')' => p = p.saturating_sub(1),
                b'[' => b += 1,
                b']' => b = b.saturating_sub(1),
                b'{' => c += 1,
                b'}' => c = c.saturating_sub(1),
                _ => {}
            }
            if p == 0 && b == 0 && c == 0 && bytes[idx].is_ascii_whitespace() {
                let rest = &s[idx..].trim_start();
                for op in ["as? ", "as! ", "as "] {
                    if let Some(target_ty) = rest.strip_prefix(op) {
                        let ty = norm(target_ty);
                        if !ty.is_empty() {
                            let tag = op.trim();
                            return format!("cast({tag} {ty})");
                        }
                    }
                }
            }
            idx += 1;
        }
    }

    if s == "true" || s == "false" {
        return "Bool".to_string();
    }
    if s == "nil" {
        return "nil".to_string();
    }
    if s == "\"\"" {
        return "String".to_string();
    }
    if let Some(num_ty) = is_swift_numeric_literal(s) {
        return num_ty.to_string();
    }

    // Bracketed type constructor `[Int]()` or `[String: Int](minimumCapacity: 4)` vs array/dict literal.
    if s.starts_with('[')
        && let Some(close) = find_matching_delim(s, 0, b'[', b']')
    {
        let tail = s[close + 1..].trim();
        if tail.starts_with('(') {
            return format!("call({})", norm(&s[..=close]));
        }
        if tail.is_empty() {
            let inner = s[1..close].trim();
            if inner.is_empty() {
                return "Array<empty>".to_string();
            }
            if inner == ":" {
                return "Dict<empty>".to_string();
            }
            let entries = split_top_level_byte(inner, b',');
            if let Some(first) = entries.first().map(|e| e.trim()).filter(|e| !e.is_empty()) {
                let kv = split_top_level_byte(first, b':');
                if kv.len() >= 2 {
                    let k_ty = classify_swift_initializer_type(kv[0]);
                    let v_ty = classify_swift_initializer_type(kv[1]);
                    return format!("Dict({k_ty}:{v_ty})");
                }
                let elem_ty = classify_swift_initializer_type(first);
                return format!("Array({elem_ty})");
            }
        }
    }

    // Tuple literal `(1, "a")`.
    if s.starts_with('(')
        && let Some(close) = find_matching_delim(s, 0, b'(', b')')
        && close + 1 == s.len()
    {
        let parts = split_top_level_byte(&s[1..close], b',');
        if parts.len() > 1 {
            let classified: Vec<String> = parts
                .into_iter()
                .map(|part| {
                    let p = part.trim();
                    let kv = split_top_level_byte(p, b':');
                    if kv.len() == 2
                        && kv[0]
                            .trim()
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        format!(
                            "{}:{}",
                            kv[0].trim(),
                            classify_swift_initializer_type(kv[1])
                        )
                    } else {
                        classify_swift_initializer_type(p)
                    }
                })
                .collect();
            return format!("Tuple({})", classified.join(","));
        }
    }

    if s.starts_with('{') {
        return "Closure".to_string();
    }

    // Implicit enum/static member `.foo` or `.foo(arg)`
    if s.starts_with('.') {
        let head = s.split(['(', '{']).next().unwrap_or(s).trim();
        return format!("dot({})", norm(head));
    }

    // Constructor or factory call `TypeName(...)`, `Module.TypeName<T>(...)`, or `TypeName.staticMember(...)`
    if s.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase()) {
        let bytes = s.as_bytes();
        let mut idx = 0usize;
        let mut angle = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            match b {
                b'<' => angle += 1,
                b'>' if angle > 0 => angle -= 1,
                b'(' | b'{' if angle == 0 => {
                    let callee = norm(&s[..idx]);
                    if !callee.is_empty() {
                        return format!("call({callee})");
                    }
                    break;
                }
                c if angle == 0
                    && !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'?')) =>
                {
                    break;
                }
                _ => {}
            }
            idx += 1;
        }
        if idx == bytes.len() {
            return format!("member({})", norm(s));
        }
    }

    format!("expr({})", norm(s))
}

/// Extract ordered ABI-sensitive layout signatures per nominal Swift type:
/// - `struct` / `class` / `actor` instance stored properties (preserving ABI-relevant attributes
///   like `@State`/`@Binding`/`@Observable`/`@Model`/`@Published`, storage modifiers like
///   `weak`/`unowned`/`lazy`, explicit `: Type`, or classified inferred initializer type so literal
///   default value edits don't false-positive while type changes trigger a rebuild)
/// - `enum` case lists (and `indirect` modifier)
/// - non-final `class` dynamically-dispatched vtable method / initializer / subscript / property
///   headers (ignoring bodies so method body edits still hot-patch).
pub(crate) fn extract_nominal_stored_properties(source: &str) -> BTreeMap<String, Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NominalKind {
        Struct,
        Class { is_final: bool },
        Actor,
        Enum,
    }

    fn normalize_ws(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn split_top_level_commas(s: &str) -> Vec<&str> {
        let bytes = s.as_bytes();
        let mut parts = Vec::new();
        let mut start = 0usize;
        let mut p_depth = 0usize;
        let mut angle_depth = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            match b {
                b'(' | b'[' => p_depth += 1,
                b')' | b']' => p_depth = p_depth.saturating_sub(1),
                b'<' if p_depth == 0 => angle_depth += 1,
                b'>' if p_depth == 0 && angle_depth > 0 => angle_depth -= 1,
                b',' if p_depth == 0 && angle_depth == 0 => {
                    parts.push(&s[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
        parts.push(&s[start..]);
        parts
    }

    let scrubbed = scrub_swift_for_layout_scan(source);
    let bytes = scrubbed.as_bytes();
    let mut result: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Stack of `(brace_depth_of_body, type_qualified_name, nominal_kind)`
    let mut nominal_stack: Vec<(usize, String, NominalKind)> = Vec::new();
    let mut pending_nominal: Option<(String, NominalKind, bool, Vec<String>)> = None;
    let mut brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut at_stmt_start = true;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' && paren_depth == 0 {
                at_stmt_start = true;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                brace_depth += 1;
                if let Some((name, kind, is_indirect_enum, type_attrs)) = pending_nominal.take() {
                    let entry = result.entry(name.clone()).or_default();
                    for attr in type_attrs {
                        entry.push(format!("type_attr {attr}"));
                    }
                    if kind == NominalKind::Enum && is_indirect_enum {
                        entry.push("indirect enum".to_string());
                    }
                    nominal_stack.push((brace_depth, name, kind));
                }
                at_stmt_start = true;
                i += 1;
                continue;
            }
            b'}' => {
                if nominal_stack
                    .last()
                    .is_some_and(|(d, _, _)| *d == brace_depth)
                {
                    nominal_stack.pop();
                }
                brace_depth = brace_depth.saturating_sub(1);
                pending_nominal = None;
                at_stmt_start = true;
                i += 1;
                continue;
            }
            b';' if paren_depth == 0 => {
                pending_nominal = None;
                at_stmt_start = true;
                i += 1;
                continue;
            }
            b'(' | b'[' => {
                paren_depth += 1;
                at_stmt_start = false;
                i += 1;
                continue;
            }
            b')' | b']' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        if !at_stmt_start || paren_depth > 0 {
            i += 1;
            continue;
        }
        at_stmt_start = false;

        // Parse leading attributes (`@State`, `@Observable`, `@Published(...)`) and declaration modifiers
        let mut cursor = i;
        let mut has_static_mod = false;
        let mut has_class_mod = false;
        let mut has_final_mod = false;
        let mut has_override_mod = false;
        let mut has_indirect_mod = false;
        let mut abi_attrs: Vec<String> = Vec::new();
        let mut storage_mods: Vec<String> = Vec::new();
        let mut decl_kw: Option<&str> = None;
        while let Some((tok, next_pos)) = next_swift_token(&scrubbed, cursor) {
            if tok.starts_with('@') {
                if is_abi_relevant_prop_attr(tok) {
                    abi_attrs.push(tok.to_string());
                }
                cursor = next_pos;
                // Skip optional attribute arguments `(...)`
                let mut p = cursor;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'(' {
                    let mut d = 1usize;
                    p += 1;
                    while p < bytes.len() && d > 0 {
                        if bytes[p] == b'(' {
                            d += 1;
                        } else if bytes[p] == b')' {
                            d -= 1;
                        }
                        p += 1;
                    }
                    cursor = p;
                }
                continue;
            }
            if tok == "unowned" {
                let mut mod_str = String::from("unowned");
                cursor = next_pos;
                let mut p = cursor;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'(' {
                    let arg_start = p;
                    let mut d = 1usize;
                    p += 1;
                    while p < bytes.len() && d > 0 {
                        if bytes[p] == b'(' {
                            d += 1;
                        } else if bytes[p] == b')' {
                            d -= 1;
                        }
                        p += 1;
                    }
                    mod_str.push_str(&normalize_ws(&scrubbed[arg_start..p]));
                    cursor = p;
                }
                storage_mods.push(mod_str);
                continue;
            }
            if tok == "weak" || tok == "lazy" {
                storage_mods.push(tok.to_string());
                cursor = next_pos;
                continue;
            }
            if tok == "private"
                || tok == "fileprivate"
                || tok == "internal"
                || tok == "public"
                || tok == "package"
                || tok == "open"
            {
                cursor = next_pos;
                let mut p = cursor;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'(' {
                    let mut d = 1usize;
                    p += 1;
                    while p < bytes.len() && d > 0 {
                        if bytes[p] == b'(' {
                            d += 1;
                        } else if bytes[p] == b')' {
                            d -= 1;
                        }
                        p += 1;
                    }
                    cursor = p;
                }
                continue;
            }
            if tok == "final" {
                has_final_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "override" {
                has_override_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "indirect" {
                has_indirect_mod = true;
                cursor = next_pos;
                continue;
            }
            if matches!(
                tok,
                "nonisolated"
                    | "convenience"
                    | "required"
                    | "mutating"
                    | "nonmutating"
                    | "distributed"
                    | "borrowing"
                    | "consuming"
            ) {
                cursor = next_pos;
                continue;
            }
            if tok == "static" {
                has_static_mod = true;
                cursor = next_pos;
                continue;
            }
            if tok == "class" {
                // Distinguish `class Foo` from `class var x` / `class func f` / `class subscript`
                if let Some((after_cls, _)) = next_swift_token(&scrubbed, next_pos)
                    && matches!(
                        after_cls,
                        "var" | "let" | "func" | "override" | "final" | "subscript"
                    )
                {
                    has_class_mod = true;
                    cursor = next_pos;
                    continue;
                }
                decl_kw = Some("class");
                cursor = next_pos;
                break;
            }
            if matches!(
                tok,
                "struct"
                    | "actor"
                    | "extension"
                    | "enum"
                    | "protocol"
                    | "let"
                    | "var"
                    | "func"
                    | "init"
                    | "subscript"
                    | "case"
            ) {
                decl_kw = Some(tok);
                cursor = next_pos;
                break;
            }
            break;
        }

        match decl_kw {
            Some(kw @ ("struct" | "class" | "actor" | "enum")) => {
                if let Some((type_name, after_name)) = next_swift_token(&scrubbed, cursor)
                    && is_swift_ident_char(type_name.as_bytes()[0])
                {
                    let qual = if let Some((_, parent_name, _)) = nominal_stack.last() {
                        format!("{parent_name}.{type_name}")
                    } else {
                        type_name.to_string()
                    };
                    let kind = match kw {
                        "struct" => NominalKind::Struct,
                        "class" => NominalKind::Class {
                            is_final: has_final_mod,
                        },
                        "actor" => NominalKind::Actor,
                        "enum" => NominalKind::Enum,
                        _ => unreachable!(),
                    };
                    let type_attrs: Vec<String> = abi_attrs
                        .into_iter()
                        .filter(|a| is_abi_relevant_type_attr(a))
                        .collect();
                    pending_nominal =
                        Some((qual, kind, kw == "enum" && has_indirect_mod, type_attrs));
                    i = after_name;
                    continue;
                }
            }
            Some("case") => {
                if let Some((nom_depth, nom_name, NominalKind::Enum)) =
                    nominal_stack.last().cloned()
                    && brace_depth == nom_depth
                {
                    let mut scan = cursor;
                    let mut p_depth = 0usize;
                    let mut angle_depth = 0usize;
                    while scan < bytes.len() {
                        match bytes[scan] {
                            b'(' | b'[' => p_depth += 1,
                            b')' | b']' => p_depth = p_depth.saturating_sub(1),
                            b'<' if p_depth == 0 => angle_depth += 1,
                            b'>' if p_depth == 0 && angle_depth > 0 => angle_depth -= 1,
                            b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => break,
                            _ => {}
                        }
                        scan += 1;
                    }
                    let raw_cases = scrubbed[cursor..scan].trim();
                    let prefix = if has_indirect_mod {
                        "indirect case"
                    } else {
                        "case"
                    };
                    for part in split_top_level_commas(raw_cases) {
                        let norm = normalize_ws(part);
                        if !norm.is_empty() {
                            result
                                .entry(nom_name.clone())
                                .or_default()
                                .push(format!("{prefix} {norm}"));
                        }
                    }
                }
            }
            Some("let" | "var") => {
                let kw = decl_kw.unwrap();
                if let Some((nom_depth, nom_name, nom_kind)) = nominal_stack.last().cloned()
                    && brace_depth == nom_depth
                    && let Some((prop_name, mut scan)) = next_swift_token(&scrubbed, cursor)
                    && is_swift_ident_char(prop_name.as_bytes()[0])
                {
                    // Scan until statement end (`\n` at depth 0, `;`, `{`, or `}`)
                    let header_start = scan;
                    let mut saw_eq = false;
                    let mut p_depth = 0usize;
                    let mut angle_depth = 0usize;
                    let mut header_end = scan;
                    let mut open_brace_pos: Option<usize> = None;
                    while scan < bytes.len() {
                        let c = bytes[scan];
                        match c {
                            b'(' | b'[' => p_depth += 1,
                            b')' | b']' => p_depth = p_depth.saturating_sub(1),
                            b'<' if p_depth == 0 => angle_depth += 1,
                            b'>' if p_depth == 0 && angle_depth > 0 => angle_depth -= 1,
                            b'=' if p_depth == 0 && angle_depth == 0 => {
                                saw_eq = true;
                            }
                            b'{' if p_depth == 0 && angle_depth == 0 => {
                                header_end = scan;
                                open_brace_pos = Some(scan);
                                break;
                            }
                            b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => {
                                header_end = scan;
                                break;
                            }
                            _ => {}
                        }
                        scan += 1;
                        header_end = scan;
                    }
                    let is_observer_brace = open_brace_pos.is_some_and(|bp| {
                        matches!(
                            next_swift_token(&scrubbed, bp + 1).map(|(t, _)| t),
                            Some("willSet" | "didSet")
                        )
                    });
                    let is_stored = match open_brace_pos {
                        None => true,
                        Some(_) if kw == "let" || saw_eq => true,
                        Some(_) => is_observer_brace,
                    };
                    let raw_hdr = scrubbed[header_start..header_end].trim();
                    let type_part = normalize_ws(raw_hdr.split('=').next().unwrap_or(""));

                    if !has_static_mod
                        && !has_class_mod
                        && nom_kind != NominalKind::Enum
                        && is_stored
                    {
                        let mut sig_prefix = String::new();
                        for attr in &abi_attrs {
                            sig_prefix.push_str(attr);
                            sig_prefix.push(' ');
                        }
                        for sm in &storage_mods {
                            sig_prefix.push_str(sm);
                            sig_prefix.push(' ');
                        }
                        if type_part.starts_with(':') {
                            result
                                .entry(nom_name)
                                .or_default()
                                .push(format!("{sig_prefix}{kw} {prop_name}{type_part}"));
                        } else {
                            // No explicit `: Type` annotation — classify the inferred
                            // initializer type so literal default changes don't
                            // false-positive while type changes trigger a rebuild.
                            let mut init_end = header_end;
                            if let Some(bp) = open_brace_pos
                                && saw_eq
                                && !is_observer_brace
                            {
                                let mut b_scan = bp;
                                let mut b_depth = 0usize;
                                let mut p2 = 0usize;
                                while b_scan < bytes.len() {
                                    match bytes[b_scan] {
                                        b'{' => b_depth += 1,
                                        b'}' => {
                                            b_depth = b_depth.saturating_sub(1);
                                        }
                                        b'(' | b'[' => p2 += 1,
                                        b')' | b']' => {
                                            p2 = p2.saturating_sub(1);
                                        }
                                        b'\n' | b';' if b_depth == 0 && p2 == 0 => {
                                            break;
                                        }
                                        _ => {}
                                    }
                                    b_scan += 1;
                                }
                                init_end = b_scan;
                            }
                            let inferred_ty = classify_swift_initializer_type(
                                scrubbed[header_start..init_end].trim(),
                            );
                            result.entry(nom_name).or_default().push(format!(
                                "{sig_prefix}{kw} {prop_name} :inferred({inferred_ty})"
                            ));
                        }
                    } else if matches!(nom_kind, NominalKind::Class { is_final: false })
                        && !has_static_mod
                        && !has_final_mod
                        && (!is_stored || has_class_mod)
                    {
                        let mut prefix = String::new();
                        if has_class_mod {
                            prefix.push_str("class ");
                        }
                        if has_override_mod {
                            prefix.push_str("override ");
                        }
                        result
                            .entry(nom_name)
                            .or_default()
                            .push(format!("vtable {prefix}{kw} {prop_name}{type_part}"));
                    }
                }
            }
            Some(kw @ ("func" | "init" | "subscript")) => {
                if let Some((nom_depth, nom_name, NominalKind::Class { is_final: false })) =
                    nominal_stack.last().cloned()
                    && brace_depth == nom_depth
                    && !has_final_mod
                    && !has_static_mod
                {
                    let mut scan = cursor;
                    let mut p_depth = 0usize;
                    let mut angle_depth = 0usize;
                    while scan < bytes.len() {
                        match bytes[scan] {
                            b'(' | b'[' => p_depth += 1,
                            b')' | b']' => p_depth = p_depth.saturating_sub(1),
                            b'<' if p_depth == 0 => angle_depth += 1,
                            b'>' if p_depth == 0 && angle_depth > 0 => angle_depth -= 1,
                            b'{' | b'\n' | b';' | b'}' if p_depth == 0 && angle_depth == 0 => {
                                break;
                            }
                            _ => {}
                        }
                        scan += 1;
                    }
                    let norm_sig = normalize_ws(&scrubbed[cursor..scan]);
                    if !norm_sig.is_empty() {
                        let mut prefix = String::new();
                        if has_class_mod {
                            prefix.push_str("class ");
                        }
                        if has_override_mod {
                            prefix.push_str("override ");
                        }
                        result
                            .entry(nom_name)
                            .or_default()
                            .push(format!("vtable {prefix}{kw} {norm_sig}"));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    result
}

/// Generate a collision-free per-invocation run ID combining PID, atomic sequence counter, and
/// timestamp entropy so concurrent `xcloom hot` processes never share intermediate object paths.
pub(crate) fn hot_run_unique_id() -> String {
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(nanos.to_le_bytes());
    let nonce8 = hex::encode(&h.finalize()[..4]);
    format!("p{}_{}_{}", std::process::id(), seq, nonce8)
}

pub(crate) fn hot_object_file_name(
    module_name: &str,
    rel: &str,
    stem: &str,
    run_id: &str,
    d_idx: usize,
) -> String {
    let h8 = hex::encode(&Sha256::digest(rel.as_bytes())[..4]);
    format!("{module_name}_{h8}_{stem}_{run_id}_{d_idx}.o")
}

type HotPropsMap = BTreeMap<String, Vec<String>>;

struct HotPropsMemCache {
    seeded_dirs: BTreeSet<PathBuf>,
    by_sha256: std::collections::HashMap<String, HotPropsMap>,
}

fn global_hot_props_cache() -> &'static std::sync::Mutex<HotPropsMemCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HotPropsMemCache>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        std::sync::Mutex::new(HotPropsMemCache {
            seeded_dirs: BTreeSet::new(),
            by_sha256: std::collections::HashMap::new(),
        })
    })
}

const HOT_PROPS_EXTRACTOR_VERSION: u32 = 3;

#[derive(serde::Serialize, serde::Deserialize)]
struct HotPropsDiskCache {
    extractor_version: u32,
    entries: std::collections::HashMap<String, HotPropsMap>,
}

fn seed_hot_props_cache_from_disk(cache_dir: &Path) {
    let Ok(mut guard) = global_hot_props_cache().lock() else {
        return;
    };
    if !guard.seeded_dirs.insert(cache_dir.to_path_buf()) {
        return;
    }
    drop(guard);
    let path = cache_dir.join("hot-props-v3.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return;
    };
    let Ok(disk) = serde_json::from_str::<HotPropsDiskCache>(&raw) else {
        return;
    };
    if disk.extractor_version != HOT_PROPS_EXTRACTOR_VERSION {
        return;
    }
    if let Ok(mut guard) = global_hot_props_cache().lock() {
        for (k, v) in disk.entries {
            guard.by_sha256.entry(k).or_insert(v);
        }
    }
}

fn persist_hot_props_cache_entries(cache_dir: &Path, new_entries: &[(String, HotPropsMap)]) {
    if new_entries.is_empty() {
        return;
    }
    let _ = fs::create_dir_all(cache_dir);
    #[cfg(unix)]
    let _flock =
        crate::spm_macros::HostMacroFlockGuard::lock(&cache_dir.join("hot-props-v3.lock")).ok();
    let path = cache_dir.join("hot-props-v3.json");
    let mut disk_map: std::collections::HashMap<String, HotPropsMap> = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<HotPropsDiskCache>(&raw).ok())
        .filter(|d| d.extractor_version == HOT_PROPS_EXTRACTOR_VERSION)
        .map(|d| d.entries)
        .unwrap_or_default();
    if disk_map.len() > 40_000 {
        disk_map.clear();
    }
    for (k, v) in new_entries {
        disk_map.insert(k.clone(), v.clone());
    }
    let wrapped = HotPropsDiskCache {
        extractor_version: HOT_PROPS_EXTRACTOR_VERSION,
        entries: disk_map,
    };
    if let Ok(json) = serde_json::to_string(&wrapped) {
        let tmp = unique_cache_tmp_path(cache_dir, "hot-props", "json");
        if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// Canonical constructor for [`DirectHotTargetEntry`] shared across app, non-app, and local SPM
/// build paths so hot-patch metadata stays consistent with the main build.
pub(super) fn build_hot_target_entry(spec: DirectHotTargetBuildSpec<'_>) -> DirectHotTargetEntry {
    use rayon::prelude::*;
    if let Some(cdir) = spec.cache_dir {
        seed_hot_props_cache_from_disk(cdir);
    }
    let hashed: Vec<(String, PathBuf, String, Option<Vec<u8>>)> = spec
        .swift_files_rel
        .par_iter()
        .filter_map(|rel| {
            let abs = spec.source_root.join(rel);
            if let Some(sc) = spec.stat_cache {
                let (_, d) = sc.hash_file(&abs).ok()?;
                Some((rel.clone(), abs, hex::encode(d), None))
            } else {
                let bytes = fs::read(&abs).ok()?;
                let h = hex::encode(Sha256::digest(&bytes));
                Some((rel.clone(), abs, h, Some(bytes)))
            }
        })
        .collect();

    let mut file_hashes = BTreeMap::new();
    let mut stored_props_by_file = BTreeMap::new();
    let mut misses: Vec<(String, PathBuf, String, Option<Vec<u8>>)> = Vec::new();
    if let Ok(guard) = global_hot_props_cache().lock() {
        for (rel, abs, h, bytes_opt) in hashed {
            file_hashes.insert(rel.clone(), h.clone());
            if let Some(props) = guard.by_sha256.get(&h) {
                stored_props_by_file.insert(rel, props.clone());
            } else {
                misses.push((rel, abs, h, bytes_opt));
            }
        }
    } else {
        for (rel, abs, h, bytes_opt) in hashed {
            file_hashes.insert(rel.clone(), h.clone());
            misses.push((rel, abs, h, bytes_opt));
        }
    }

    if !misses.is_empty() {
        // Compute hash + extracted properties from the EXACT same read bytes on miss so a
        // concurrent edit between `stat_cache.hash_file` and `fs::read` can never poison the cache.
        let computed: Vec<(String, String, HotPropsMap)> = misses
            .into_par_iter()
            .filter_map(|(rel, abs, h, bytes_opt)| {
                let (bytes, fresh_h) = match bytes_opt {
                    Some(b) => (b, h),
                    None => {
                        let b = fs::read(&abs).ok()?;
                        let fh = hex::encode(Sha256::digest(&b));
                        (b, fh)
                    }
                };
                let props = extract_nominal_stored_properties(&String::from_utf8_lossy(&bytes));
                Some((rel, fresh_h, props))
            })
            .collect();
        let mut to_persist: Vec<(String, HotPropsMap)> = Vec::with_capacity(computed.len());
        if let Ok(mut guard) = global_hot_props_cache().lock() {
            if guard.by_sha256.len() > 60_000 {
                guard.by_sha256.clear();
            }
            for (rel, h, props) in computed {
                file_hashes.insert(rel.clone(), h.clone());
                stored_props_by_file.insert(rel, props.clone());
                guard.by_sha256.insert(h.clone(), props.clone());
                to_persist.push((h, props));
            }
        } else {
            for (rel, h, props) in computed {
                file_hashes.insert(rel.clone(), h.clone());
                stored_props_by_file.insert(rel, props.clone());
                to_persist.push((h, props));
            }
        }
        if let Some(cdir) = spec.cache_dir {
            persist_hot_props_cache_entries(cdir, &to_persist);
        }
    }

    let dir_swift_snapshot_rel =
        collect_swift_files_in_dirs(&spec.target_source_dirs, spec.source_root);
    let hot_ready = spec
        .base_flags
        .iter()
        .any(|f| f == "-enable-implicit-dynamic");
    DirectHotTargetEntry {
        target_name: spec.target_name.to_string(),
        module_name: spec.module_name.to_string(),
        triple: spec.triple.to_string(),
        platform: spec.tc.platform.as_str().to_string(),
        min_os: spec.min_os.to_string(),
        sdk_path: Some(spec.tc.sdk_path.clone()),
        sdk_version: Some(spec.tc.sdk_version.clone()),
        is_appex: spec.is_appex,
        application_extension_api_only: spec.application_extension_api_only,
        is_local_spm: spec.is_local_spm,
        enable_testability: spec.enable_testability,
        hot_ready,
        swift_files_rel: spec.swift_files_rel,
        extra_generated_swift: spec.extra_generated_swift,
        base_flags: spec.base_flags,
        header_dirs: spec.header_dirs,
        bridging_header: spec.bridging_header,
        dep_swiftmodule_dirs: spec.dep_swiftmodule_dirs,
        dep_modulemaps: spec.dep_modulemaps,
        app_bundle_path: spec.app_bundle_path,
        executable_path: spec.executable_path,
        inc_dir: spec.inc_dir,
        dep_search_args: spec.dep_search_args,
        header_and_bridge_args: spec.header_and_bridge_args,
        target_source_dirs: spec.target_source_dirs,
        dir_swift_snapshot_rel,
        file_hashes,
        stored_props_by_file,
    }
}

pub(super) fn save_hot_index_if_changed(path: &Path, idx: &DirectHotIndex) -> Result<()> {
    let serialized = serde_json::to_string(idx)?;
    if fs::read_to_string(path).ok().as_deref() == Some(serialized.as_str()) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_cache_tmp_path(path.parent().unwrap_or(Path::new(".")), "hot-index", "json");
    fs::write(&tmp, serialized)?;
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

fn make_requires_full_rebuild_result(
    entry: &DirectHotTargetEntry,
    source_file: PathBuf,
    reason: String,
    elapsed: Duration,
) -> DirectHotPatchResult {
    DirectHotPatchResult {
        engine: "direct".to_string(),
        module_name: entry.module_name.clone(),
        target_name: entry.target_name.clone(),
        source_file,
        compiled_files: Vec::new(),
        refreshed_modules: Vec::new(),
        requires_full_rebuild: true,
        rebuild_reason: Some(reason),
        hot_ready: entry.hot_ready,
        patch_sha12: String::new(),
        pending_index_additions: Vec::new(),
        install_name: String::new(),
        dylib_path: PathBuf::new(),
        dylib_bytes: 0,
        platform: entry.platform.clone(),
        triple: entry.triple.clone(),
        compile_ms: 0,
        link_ms: 0,
        sign_ms: 0,
        total_ms: elapsed.as_millis() as u64,
        total_seconds: elapsed.as_secs_f64(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_hot_frontend_common_args(
    entry: &DirectHotTargetEntry,
    index: &DirectHotIndex,
    dev_dir: &Path,
    hot_plat: ApplePlatform,
    effective_sdk_version: &str,
    refreshed_smod_dir: Option<&Path>,
) -> Result<(Vec<String>, PathBuf)> {
    let mut fe_args = swiftc_args_to_frontend_args(&entry.base_flags);
    let has_debug_info = entry.base_flags.iter().any(|f| f == "-g");
    let hot_session_file = index.shared_module_cache.join("Session.modulevalidation");
    fe_args.extend(frontend_sdk_canon_args(
        hot_plat,
        effective_sdk_version,
        has_debug_info,
        hot_session_file
            .is_file()
            .then_some(hot_session_file.as_path()),
    ));
    let hot_tc_usr = dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr");
    let extra_plugins = discover_macos_direct_frontend_plugin_args(dev_dir, &hot_tc_usr, hot_plat);
    append_dedup_plugin_args(&mut fe_args, &extra_plugins);
    fe_args.push("-module-cache-path".into());
    fe_args.push(index.shared_module_cache.display().to_string());

    if let Some(refreshed) = refreshed_smod_dir {
        fe_args.push("-I".into());
        fe_args.push(refreshed.display().to_string());
    }

    let mut comp_cwd = index.source_root.clone();
    let can_reuse_inc_args = (!entry.dep_search_args.is_empty()
        || !entry.header_and_bridge_args.is_empty())
        && entry.inc_dir.as_ref().is_some_and(|d| d.is_dir());
    if can_reuse_inc_args {
        let inc_d = entry.inc_dir.as_ref().unwrap();
        let wt_link = inc_d.join(".wt");
        let priors_mtime = fs::metadata(inc_d.join("master.priors"))
            .ok()
            .and_then(|m| m.modified().ok());
        ensure_symlink(&index.source_root, &wt_link)?;
        if let Some(pm) = priors_mtime {
            let older = pm.checked_sub(Duration::from_secs(2)).unwrap_or(UNIX_EPOCH);
            set_path_mtime(&wt_link, older, false);
        }
        fe_args.extend(entry.header_and_bridge_args.iter().cloned());
        fe_args.extend(entry.dep_search_args.iter().cloned());
        let uses_src_cwd = entry.header_and_bridge_args.iter().any(|a| {
            a == "../.wt"
                || a.starts_with("../.wt/")
                || a == "-I../.wt"
                || a.starts_with("-I../.wt/")
        });
        if uses_src_cwd {
            let src_d = inc_d.join(".src");
            fs::create_dir_all(&src_d)?;
            comp_cwd = src_d;
        } else {
            comp_cwd = inc_d.clone();
        }
    } else {
        if let Some(ref bh) = entry.bridging_header
            && bh.is_file()
        {
            fe_args.push("-import-objc-header".into());
            fe_args.push(bh.display().to_string());
        }
        let mut seen_inc: BTreeSet<PathBuf> = BTreeSet::new();
        for hd in &entry.header_dirs {
            if seen_inc.insert(hd.clone()) {
                fe_args.push("-I".into());
                fe_args.push(hd.display().to_string());
                fe_args.push("-Xcc".into());
                fe_args.push(format!("-I{}", hd.display()));
            }
        }
        for sm in &entry.dep_swiftmodule_dirs {
            if seen_inc.insert(sm.clone()) {
                fe_args.push("-I".into());
                fe_args.push(sm.display().to_string());
            }
        }
        for mm in &entry.dep_modulemaps {
            if mm.is_file() {
                fe_args.push("-Xcc".into());
                fe_args.push(format!("-fmodule-map-file={}", mm.display()));
                if let Some(parent) = mm.parent()
                    && seen_inc.insert(parent.to_path_buf())
                {
                    fe_args.push("-I".into());
                    fe_args.push(parent.display().to_string());
                    fe_args.push("-Xcc".into());
                    fe_args.push(format!("-I{}", parent.display()));
                }
            }
        }
    }
    Ok((fe_args, comp_cwd))
}

/// Locate the best matching indexed target for a newly created `.swift` file that is not yet
/// listed in `hot-index.json`, borrowing compiler flags from a sibling `.swift` file in the same
/// directory or nearest parent directory within the same target.
pub(super) fn find_sibling_target_for_new_swift_file<'a>(
    plat_targets: &[&'a DirectHotTargetEntry],
    source_root: &Path,
    new_abs: &Path,
) -> Option<&'a DirectHotTargetEntry> {
    if !new_abs
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
    {
        return None;
    }
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let canon_new = fs::canonicalize(new_abs).unwrap_or_else(|_| new_abs.to_path_buf());
    let new_dir = canon_new.parent()?;

    let mut best: Option<((usize, usize), &'a DirectHotTargetEntry)> = None;
    for &entry in plat_targets {
        let mut entry_score: Option<(usize, usize)> = None;
        let mut consider = |tier: usize, depth: usize| {
            let cand = (tier, depth);
            if entry_score.is_none_or(|cur| cand > cur) {
                entry_score = Some(cand);
            }
        };

        let mut indexed_files: Vec<PathBuf> = Vec::with_capacity(entry.swift_files_rel.len());
        let mut cand_dirs: Vec<PathBuf> = Vec::new();
        for rel in &entry.swift_files_rel {
            let joined = source_root.join(rel);
            let canon = fs::canonicalize(&joined).unwrap_or(joined);
            if let Some(p) = canon.parent() {
                cand_dirs.push(p.to_path_buf());
            }
            indexed_files.push(canon);
        }
        for d in &entry.target_source_dirs {
            let canon = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
            cand_dirs.push(canon);
        }

        for dir in &cand_dirs {
            let depth = dir.components().count();
            if new_dir == dir {
                consider(3, depth);
            } else if new_dir.starts_with(dir) {
                consider(2, depth);
            }
        }

        for anc in new_dir.ancestors() {
            if !anc.starts_with(&canon_root) {
                break;
            }
            if anc == canon_root {
                if indexed_files.iter().any(|f| f.parent() == Some(anc)) {
                    consider(1, anc.components().count());
                }
                break;
            }
            if indexed_files.iter().any(|f| f.starts_with(anc))
                || entry.target_source_dirs.iter().any(|d| {
                    let cd = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
                    cd.starts_with(anc)
                })
            {
                consider(1, anc.components().count());
                break;
            }
        }

        if let Some(sc) = entry_score
            && best.is_none_or(|(b_sc, _)| sc > b_sc)
        {
            best = Some((sc, entry));
        }
    }

    best.map(|(_, entry)| entry)
}

/// Compile (and cache per SDK + target triple) the embedded `hot_rebind.c` Mach-O `LC_SYMTAB` +
/// ObjC constructor object (`xcloom_hot_rebind_<sha12>.o`) so hot `.dylib` patches automatically
/// rebind Swift `_TX` dispatch slots and ObjC method IMPs on `dlopen`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_cached_hot_rebind_object(
    clang_bin: &Path,
    dev_dir: &Path,
    sdk_path: &Path,
    triple: &str,
    appex_api_only: bool,
    hot_dir: &Path,
    run_id: &str,
    limits: &WaitLimits,
) -> Result<PathBuf> {
    let rebind_src = xcloom_core::macho::XCLOOM_HOT_REBIND_C;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-hot-rebind-v1\0");
    hasher.update(rebind_src.as_bytes());
    hasher.update(b"\0");
    hasher.update(sdk_path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(triple.as_bytes());
    hasher.update(b"\0");
    hasher.update([u8::from(appex_api_only)]);
    let key12 = hex::encode(&hasher.finalize()[..6]);

    let obj_path = hot_dir.join(format!("xcloom_hot_rebind_{key12}.o"));
    if obj_path.is_file() {
        return Ok(obj_path);
    }

    let c_path = hot_dir.join(format!(".xcloom_hot_rebind_{key12}_{run_id}.c"));
    let tmp_obj = hot_dir.join(format!(".xcloom_hot_rebind_{key12}_{run_id}.o.tmp"));
    fs::write(&c_path, rebind_src).with_context(|| format!("writing {}", c_path.display()))?;

    let mut cmd = Command::new(clang_bin);
    cmd.args([
        "-O2",
        "-c",
        "-target",
        triple,
        "-isysroot",
        &sdk_path.display().to_string(),
    ]);
    if appex_api_only {
        cmd.arg("-fapplication-extension");
    }
    cmd.arg(&c_path)
        .arg("-o")
        .arg(&tmp_obj)
        .env("DEVELOPER_DIR", dev_dir);

    let res = finish_checked_output_limited(cmd, clang_bin, "clang -c xcloom_hot_rebind.c", limits);
    let _ = fs::remove_file(&c_path);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_obj);
        return Err(err);
    }
    if fs::rename(&tmp_obj, &obj_path).is_err() {
        if obj_path.is_file() {
            let _ = fs::remove_file(&tmp_obj);
        } else {
            fs::copy(&tmp_obj, &obj_path)?;
            let _ = fs::remove_file(&tmp_obj);
        }
    }
    Ok(obj_path)
}

/// Compile one or more modified Swift source files across local SwiftPM targets and the app
/// target into a content-hashed signed Mach-O `.dylib` (`patch-<sha12>.dylib` with install_name
/// `@rpath/patch-<sha12>.dylib`) using `<work_dir>/hot-index.json`.
pub fn build_direct_hot_dylib(opts: &DirectHotPatchOptions) -> Result<DirectHotPatchResult> {
    let t_total = Instant::now();
    let child_limits = opts.run.limits();
    let index_path = opts.work_dir.join("hot-index.json");
    if !index_path.is_file() {
        bail!(
            "direct hot index not found at {} (run `xcloom build --local --engine direct` first)",
            index_path.display()
        );
    }
    let mut index: DirectHotIndex = serde_json::from_str(
        &fs::read_to_string(&index_path)
            .with_context(|| format!("reading {}", index_path.display()))?,
    )
    .with_context(|| format!("parsing {}", index_path.display()))?;

    let canon_source_root =
        fs::canonicalize(&index.source_root).unwrap_or_else(|_| index.source_root.clone());

    let explicit_file_opt: Option<PathBuf> = (!opts.file_path.as_os_str().is_empty()).then(|| {
        if opts.file_path.is_absolute() {
            fs::canonicalize(&opts.file_path).unwrap_or_else(|_| opts.file_path.clone())
        } else {
            let p = index.source_root.join(&opts.file_path);
            fs::canonicalize(&p).unwrap_or(p)
        }
    });

    // Resolve target platform (`--platform` > `index.default_platform` > first indexed target).
    let requested_plat_norm = opts
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| p.parse::<ApplePlatform>().map(|p| p.as_str().to_string()))
        .transpose()?;

    let matches_file_in_entry = |e: &DirectHotTargetEntry, abs: &Path| -> bool {
        let rel_canon = display_rel(abs, &canon_source_root);
        let rel_raw = display_rel(abs, &index.source_root);
        e.swift_files_rel.iter().any(|r| {
            r == &rel_canon
                || r == &rel_raw
                || fs::canonicalize(index.source_root.join(r))
                    .ok()
                    .is_some_and(|c| c == abs)
        })
    };

    if let Some(ref edited_abs) = explicit_file_opt {
        let exists_in_any = index
            .targets
            .iter()
            .any(|e| matches_file_in_entry(e, edited_abs));
        if !edited_abs.is_file() {
            if exists_in_any {
                let entry = index
                    .targets
                    .iter()
                    .find(|e| matches_file_in_entry(e, edited_abs))
                    .unwrap();
                return Ok(make_requires_full_rebuild_result(
                    entry,
                    edited_abs.clone(),
                    format!("Swift source file deleted: {}", edited_abs.display()),
                    t_total.elapsed(),
                ));
            }
            bail!(
                "hot-patch Swift file does not exist: {}",
                edited_abs.display()
            );
        }
    }

    let effective_platform = if let Some(ref rp) = requested_plat_norm {
        rp.clone()
    } else if !index.default_platform.trim().is_empty() {
        index.default_platform.trim().to_string()
    } else if let Some(ref edited_abs) = explicit_file_opt {
        index
            .targets
            .iter()
            .find(|e| matches_file_in_entry(e, edited_abs))
            .map(|e| e.platform.clone())
            .unwrap_or_else(|| {
                index
                    .targets
                    .first()
                    .map(|e| e.platform.clone())
                    .unwrap_or_else(|| "ios-simulator".to_string())
            })
    } else {
        index
            .targets
            .first()
            .map(|e| e.platform.clone())
            .unwrap_or_else(|| "ios-simulator".to_string())
    };

    let plat_targets: Vec<&DirectHotTargetEntry> = index
        .targets
        .iter()
        .filter(|e| e.platform.eq_ignore_ascii_case(&effective_platform))
        .collect();
    if plat_targets.is_empty() {
        let req_label = opts
            .platform
            .as_deref()
            .unwrap_or(effective_platform.as_str());
        if let Some(ref edited_abs) = explicit_file_opt {
            bail!(
                "file '{}' was not found for platform '{}' in {} (run `xcloom build --local --platform {} --engine direct` first)",
                edited_abs.display(),
                req_label,
                index_path.display(),
                req_label
            );
        }
        bail!(
            "no indexed targets found for platform '{}' in {} (run `xcloom build --local --platform {} --engine direct` first)",
            req_label,
            index_path.display(),
            req_label
        );
    }

    let mut explicit_new_file_target: Option<(&DirectHotTargetEntry, String)> = None;
    if let Some(ref edited_abs) = explicit_file_opt {
        let found_for_plat = plat_targets
            .iter()
            .any(|e| matches_file_in_entry(e, edited_abs));
        if !found_for_plat {
            if let Some(sibling_target) = find_sibling_target_for_new_swift_file(
                &plat_targets,
                &index.source_root,
                edited_abs,
            ) {
                let rel = display_rel(edited_abs, &canon_source_root);
                explicit_new_file_target = Some((sibling_target, rel));
            } else {
                if let Some(ref req_plat) = opts.platform {
                    bail!(
                        "file '{}' was not found for platform '{}' in {} (run `xcloom build --local --platform {} --engine direct` first)",
                        edited_abs.display(),
                        req_plat,
                        index_path.display(),
                        req_plat
                    );
                }
                bail!(
                    "file '{}' was not found in any Swift target in {}",
                    edited_abs.display(),
                    index_path.display()
                );
            }
        }
    }

    // Scan all targets on `effective_platform` for:
    //   1. Deleted Swift files (`swift_files_rel` entry missing on disk)
    //   2. Newly added Swift files (borrowing sibling target compiler flags cleanly!)
    //   3. Modified Swift files (`file_hashes` mismatch or explicit `file_path`)
    //   4. Stored-property layout changes in modified Swift files
    struct DirtyTargetWork<'a> {
        entry: &'a DirectHotTargetEntry,
        dirty_abs_files: Vec<(String, PathBuf, String)>,
    }
    type NewlyDiscoveredTarget = (String, String, Vec<(String, String, HotPropsMap)>);
    let mut dirty_targets: Vec<DirtyTargetWork<'_>> = Vec::new();
    let mut newly_discovered_by_target: Vec<NewlyDiscoveredTarget> = Vec::new();

    for entry in &plat_targets {
        // If `scheme_or_target` names a specific non-app SPM module and `entry` is neither that
        // target nor an upstream local SPM dependency, we still check layout/added/deleted on
        // matching targets.
        let scheme_matches = opts.scheme_or_target.as_deref().is_none_or(|s| {
            entry.target_name.eq_ignore_ascii_case(s)
                || entry.module_name.eq_ignore_ascii_case(s)
                || entry.is_local_spm
        });
        if !scheme_matches {
            continue;
        }

        // 1. Deleted files
        for rel in &entry.swift_files_rel {
            let abs = index.source_root.join(rel);
            if !abs.is_file() {
                return Ok(make_requires_full_rebuild_result(
                    entry,
                    abs.clone(),
                    format!(
                        "Swift source file deleted from target '{}': {rel}",
                        entry.target_name
                    ),
                    t_total.elapsed(),
                ));
            }
        }

        let mut target_dirty: Vec<(String, PathBuf, String)> = Vec::new();
        let mut seen_dirty_canon: BTreeSet<PathBuf> = BTreeSet::new();

        // 2. Newly added Swift files: borrow this target's module & compiler flags instead of
        //    forcing a full rebuild. ALWAYS scan `entry.target_source_dirs` even when `--file`
        //    is passed so newly created sibling `.swift` files are compiled and persisted into
        //    `hot-index.json`.
        let mut target_newly_discovered: Vec<(String, String, HotPropsMap)> = Vec::new();
        if let Some((matched_entry, ref new_rel)) = explicit_new_file_target
            && std::ptr::eq(matched_entry, *entry)
            && let Some(ref edited_abs) = explicit_file_opt
        {
            let bytes = fs::read(edited_abs)
                .with_context(|| format!("reading new Swift source {}", edited_abs.display()))?;
            let cur_hash = hex::encode(Sha256::digest(&bytes));
            if seen_dirty_canon.insert(edited_abs.clone()) {
                let props = extract_nominal_stored_properties(&String::from_utf8_lossy(&bytes));
                target_newly_discovered.push((new_rel.clone(), cur_hash.clone(), props));
                target_dirty.push((new_rel.clone(), edited_abs.clone(), cur_hash));
            }
        }
        if !entry.target_source_dirs.is_empty() {
            let known: BTreeSet<&str> = entry
                .dir_swift_snapshot_rel
                .iter()
                .map(String::as_str)
                .chain(entry.swift_files_rel.iter().map(String::as_str))
                .collect();
            let now_files =
                collect_swift_files_in_dirs(&entry.target_source_dirs, &index.source_root);
            for nf in now_files {
                if !known.contains(nf.as_str()) {
                    let added_abs = index.source_root.join(&nf);
                    let canon = fs::canonicalize(&added_abs).unwrap_or(added_abs);
                    if canon.is_file() && seen_dirty_canon.insert(canon.clone()) {
                        let bytes = fs::read(&canon).with_context(|| {
                            format!("reading new Swift source {}", canon.display())
                        })?;
                        let cur_hash = hex::encode(Sha256::digest(&bytes));
                        let props =
                            extract_nominal_stored_properties(&String::from_utf8_lossy(&bytes));
                        target_newly_discovered.push((nf.clone(), cur_hash.clone(), props));
                        target_dirty.push((nf, canon, cur_hash));
                    }
                }
            }
        }

        // 3. Modified files + stored-property check
        for rel in &entry.swift_files_rel {
            let abs = index.source_root.join(rel);
            let canon = fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
            let bytes = fs::read(&canon)
                .with_context(|| format!("reading Swift source {}", canon.display()))?;
            let cur_hash = hex::encode(Sha256::digest(&bytes));
            let is_explicit = explicit_file_opt.as_deref() == Some(canon.as_path());
            let is_changed = match entry.file_hashes.get(rel) {
                Some(prev_h) => prev_h != &cur_hash,
                None => is_explicit,
            };
            if is_changed || is_explicit {
                if let Some(baseline_props) = entry.stored_props_by_file.get(rel) {
                    let cur_props =
                        extract_nominal_stored_properties(&String::from_utf8_lossy(&bytes));
                    if &cur_props != baseline_props {
                        return Ok(make_requires_full_rebuild_result(
                            entry,
                            canon,
                            format!(
                                "stored property layout changed in '{}' (target '{}')",
                                rel, entry.target_name
                            ),
                            t_total.elapsed(),
                        ));
                    }
                }
                if seen_dirty_canon.insert(canon.clone()) {
                    target_dirty.push((rel.clone(), canon, cur_hash));
                }
            }
        }

        if !target_newly_discovered.is_empty() {
            newly_discovered_by_target.push((
                entry.target_name.clone(),
                entry.platform.clone(),
                target_newly_discovered,
            ));
        }

        if !target_dirty.is_empty() {
            if !entry.enable_testability {
                bail!(
                    "XCLOOM-HOT-TESTABILITY: target '{}' was compiled without `-enable-testing` (`ENABLE_TESTABILITY=NO`); rebuild Debug with `ENABLE_TESTABILITY=YES` before running `xcloom hot`",
                    entry.target_name
                );
            }
            dirty_targets.push(DirtyTargetWork {
                entry,
                dirty_abs_files: target_dirty,
            });
        }
    }

    if dirty_targets.is_empty() {
        bail!(
            "no modified Swift files detected since the last direct build in {} (edit a .swift file or pass `--file <path>`)",
            index.source_root.display()
        );
    }

    // Order dirty targets so local SwiftPM libraries compile and refresh `.swiftmodule` BEFORE
    // Xcode frameworks/extensions and BEFORE the main application target.
    dirty_targets.sort_by_key(|w| {
        if w.entry.is_local_spm {
            0usize
        } else if w.entry.is_appex {
            2usize
        } else if w.entry.app_bundle_path.as_os_str().is_empty() {
            1usize
        } else {
            3usize
        }
    });

    let primary_entry = dirty_targets.last().map(|w| w.entry).unwrap();
    let all_targets_hot_ready = dirty_targets.iter().all(|w| w.entry.hot_ready);
    let primary_module_name = primary_entry.module_name.clone();
    let primary_target_name = primary_entry.target_name.clone();
    let primary_platform = primary_entry.platform.clone();
    let primary_triple = primary_entry.triple.clone();

    let dev_dir = opts
        .developer_dir
        .clone()
        .unwrap_or_else(|| index.developer_dir.clone());
    let tc_bin = dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr/bin");
    let swift_frontend_bin = tc_bin.join("swift-frontend");
    let swiftc_bin = tc_bin.join("swiftc");
    let clang_bin = tc_bin.join("clang");
    if !clang_bin.is_file() || (!swift_frontend_bin.is_file() && !swiftc_bin.is_file()) {
        bail!(
            "Xcode direct toolchain tools not found under {}",
            tc_bin.display()
        );
    }
    let comp_bin = if swift_frontend_bin.is_file() {
        &swift_frontend_bin
    } else {
        &swiftc_bin
    };

    let raw_hot_dir = opts.work_dir.join("hot");
    fs::create_dir_all(&raw_hot_dir)?;
    let hot_dir = fs::canonicalize(&raw_hot_dir).unwrap_or(raw_hot_dir);
    let run_id = hot_run_unique_id();
    let refreshed_smod_dir = hot_dir.join(format!("refreshed-swiftmods-{run_id}"));

    let hot_plat = if primary_entry.platform.trim().is_empty() {
        ApplePlatform::IosSimulator
    } else {
        primary_entry
            .platform
            .parse::<ApplePlatform>()
            .with_context(|| {
                format!(
                    "hot index entry for target '{}' in {}",
                    primary_entry.target_name,
                    index_path.display()
                )
            })?
    };
    let effective_sdk_path = primary_entry.sdk_path.as_deref().unwrap_or(&index.sdk_path);
    let effective_sdk_version = primary_entry
        .sdk_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&index.sdk_version);

    let t_compile = Instant::now();
    let mut compiled_obj_paths: Vec<PathBuf> = Vec::new();
    let mut compiled_files: Vec<PathBuf> = Vec::new();
    let mut refreshed_modules: Vec<String> = Vec::new();
    let need_spm_module_refresh =
        dirty_targets.len() > 1 && dirty_targets.iter().any(|w| w.entry.is_local_spm);
    if need_spm_module_refresh {
        fs::create_dir_all(&refreshed_smod_dir)?;
    }

    for work in &dirty_targets {
        let entry = work.entry;
        let (common_fe_args, comp_cwd) = build_hot_frontend_common_args(
            entry,
            &index,
            &dev_dir,
            hot_plat,
            effective_sdk_version,
            need_spm_module_refresh.then_some(refreshed_smod_dir.as_path()),
        )?;

        // Refresh upstream local SwiftPM `.swiftmodule` when downstream targets are also dirty
        // so new public/package functions in the SPM module resolve cleanly!
        if need_spm_module_refresh && entry.is_local_spm {
            let smod_out = refreshed_smod_dir.join(format!("{}.swiftmodule", entry.module_name));
            let mut em_args = vec![
                "-frontend".to_string(),
                "-emit-module".to_string(),
                "-o".to_string(),
                smod_out.display().to_string(),
                "-experimental-skip-non-inlinable-function-bodies-without-types".to_string(),
            ];
            em_args.extend(common_fe_args.iter().cloned());
            let mut em_seen: BTreeSet<PathBuf> = BTreeSet::new();
            for rel in &entry.swift_files_rel {
                let abs = index.source_root.join(rel);
                let canon = fs::canonicalize(&abs).unwrap_or(abs);
                if em_seen.insert(canon.clone()) {
                    em_args.push(canon.display().to_string());
                }
            }
            for (_, canon, _) in &work.dirty_abs_files {
                if em_seen.insert(canon.clone()) {
                    em_args.push(canon.display().to_string());
                }
            }
            for generated in &entry.extra_generated_swift {
                if generated.is_file() {
                    em_args.push(generated.display().to_string());
                }
            }
            opts.run.reach("emit-module");
            let mut em_cmd = Command::new(comp_bin);
            em_cmd
                .args(&em_args)
                .current_dir(&comp_cwd)
                .env("DEVELOPER_DIR", &dev_dir);
            if let Err(err) = finish_checked_output_limited(
                em_cmd,
                comp_bin,
                &format!("swift-frontend hot -emit-module ({})", entry.module_name),
                &child_limits,
            ) {
                let _ = fs::remove_dir_all(&refreshed_smod_dir);
                return Err(err);
            }
            refreshed_modules.push(entry.module_name.clone());
        }

        // Compile all dirty `.swift` files of `entry` together in one multi-primary invocation
        // while preserving canonical module file order (matching `-emit-module` and the base
        // build) so SILGen assigns implicit inherited protocol conformances identically.
        struct HotSwiftInput {
            arg: String,
            dirty: Option<(usize, String, PathBuf)>,
        }
        let mut dirty_by_canon: std::collections::BTreeMap<PathBuf, (usize, &str)> =
            std::collections::BTreeMap::new();
        for (d_idx, (rel, canon, _)) in work.dirty_abs_files.iter().enumerate() {
            dirty_by_canon.insert(canon.clone(), (d_idx, rel.as_str()));
        }
        let mut all_hot_inputs: Vec<HotSwiftInput> = Vec::new();
        let mut seen_dirty: BTreeSet<PathBuf> = BTreeSet::new();
        for rel in &entry.swift_files_rel {
            let abs = index.source_root.join(rel);
            let canon = fs::canonicalize(&abs).unwrap_or(abs);
            let dirty = dirty_by_canon.get(&canon).map(|&(d_idx, dirty_rel)| {
                seen_dirty.insert(canon.clone());
                (d_idx, dirty_rel.to_string(), canon.clone())
            });
            all_hot_inputs.push(HotSwiftInput {
                arg: canon.display().to_string(),
                dirty,
            });
        }
        for generated in &entry.extra_generated_swift {
            if generated.is_file() {
                let canon = fs::canonicalize(generated).unwrap_or_else(|_| generated.clone());
                let dirty = if !seen_dirty.contains(&canon) {
                    dirty_by_canon.get(&canon).map(|&(d_idx, dirty_rel)| {
                        seen_dirty.insert(canon.clone());
                        (d_idx, dirty_rel.to_string(), canon.clone())
                    })
                } else {
                    None
                };
                all_hot_inputs.push(HotSwiftInput {
                    arg: generated.display().to_string(),
                    dirty,
                });
            }
        }
        for (d_idx, (rel, canon, _)) in work.dirty_abs_files.iter().enumerate() {
            if seen_dirty.insert(canon.clone()) {
                all_hot_inputs.push(HotSwiftInput {
                    arg: canon.display().to_string(),
                    dirty: Some((d_idx, rel.clone(), canon.clone())),
                });
            }
        }
        let primary_indices: Vec<usize> = all_hot_inputs
            .iter()
            .enumerate()
            .filter_map(|(i, inp)| inp.dirty.as_ref().map(|_| i))
            .collect();
        let mut fe_args: Vec<String> = vec!["-frontend".to_string(), "-c".to_string()];
        let ordered_primaries = swift_compile::push_canonical_primary_file_inputs(
            &mut fe_args,
            &all_hot_inputs,
            &primary_indices,
            |inp| inp.arg.as_str(),
        );
        let mut target_objs: Vec<PathBuf> = Vec::with_capacity(ordered_primaries.len());
        for &idx in &ordered_primaries {
            let Some((d_idx, rel, canon)) = &all_hot_inputs[idx].dirty else {
                continue;
            };
            let stem = canon
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("patch");
            let obj_p = hot_dir.join(hot_object_file_name(
                &entry.module_name,
                rel,
                stem,
                &run_id,
                *d_idx,
            ));
            target_objs.push(obj_p);
            compiled_files.push(canon.clone());
        }
        fe_args.extend(common_fe_args);
        fe_args.push("-enable-private-imports".into());
        fe_args.push("-enable-implicit-dynamic".into());
        for obj_p in &target_objs {
            fe_args.push("-o".into());
            fe_args.push(obj_p.display().to_string());
        }

        opts.run.reach("compile");
        let mut comp_cmd = Command::new(comp_bin);
        comp_cmd
            .args(&fe_args)
            .current_dir(&comp_cwd)
            .env("DEVELOPER_DIR", &dev_dir);
        if let Err(err) = finish_checked_output_limited(
            comp_cmd,
            comp_bin,
            &format!("swift-frontend hot-patch ({})", entry.module_name),
            &child_limits,
        ) {
            for p in &compiled_obj_paths {
                let _ = fs::remove_file(p);
            }
            for p in &target_objs {
                let _ = fs::remove_file(p);
            }
            if need_spm_module_refresh {
                let _ = fs::remove_dir_all(&refreshed_smod_dir);
            }
            return Err(err);
        }
        compiled_obj_paths.extend(target_objs);
    }
    if need_spm_module_refresh {
        let _ = fs::remove_dir_all(&refreshed_smod_dir);
    }
    let compile_ms = t_compile.elapsed().as_millis() as u64;

    // Compute content-addressed `<sha12>` over compiled `.o` bytes + module + triple so two
    // distinct patch generations NEVER collide on filename or `@rpath/patch-<sha12>.dylib` install_name!
    let mut patch_hasher = Sha256::new();
    patch_hasher.update(b"xcloom-hot-patch-v3\0");
    patch_hasher.update(primary_entry.module_name.as_bytes());
    patch_hasher.update(b"\0");
    patch_hasher.update(primary_entry.triple.as_bytes());
    patch_hasher.update(b"\0");
    for obj_p in &compiled_obj_paths {
        let bytes = fs::read(obj_p).with_context(|| format!("reading {}", obj_p.display()))?;
        patch_hasher.update((bytes.len() as u64).to_le_bytes());
        patch_hasher.update(&bytes);
    }
    let patch_sha12 = hex::encode(&patch_hasher.finalize()[..6]);
    let install_name = format!("@rpath/patch-{patch_sha12}.dylib");
    let out_dylib = opts
        .out_dylib
        .clone()
        .unwrap_or_else(|| hot_dir.join(format!("patch-{patch_sha12}.dylib")));
    let out_parent = out_dylib.parent().unwrap_or(hot_dir.as_path());
    fs::create_dir_all(out_parent)?;
    let staged_dylib = out_parent.join(format!(".patch-{patch_sha12}-{run_id}.dylib.tmp"));

    // Step 2: Compile/reuse `hot_rebind.c` constructor object and fast dynamic library link
    // with `-undefined dynamic_lookup -Wl,-no_deduplicate` so `_TX` slots rebind on `dlopen`.
    let t_link = Instant::now();
    let appex_api_only = primary_entry.is_appex || primary_entry.application_extension_api_only;
    let rebind_obj = match compile_cached_hot_rebind_object(
        &clang_bin,
        &dev_dir,
        effective_sdk_path,
        &primary_entry.triple,
        appex_api_only,
        &hot_dir,
        &run_id,
        &child_limits,
    ) {
        Ok(p) => p,
        Err(err) => {
            for obj_p in &compiled_obj_paths {
                let _ = fs::remove_file(obj_p);
            }
            return Err(err);
        }
    };
    let plat_subdir = hot_plat.sdk_platform_name();
    let mut link_args = vec![
        "-target".to_string(),
        primary_entry.triple.clone(),
        "-isysroot".to_string(),
        effective_sdk_path.display().to_string(),
        "-dynamiclib".to_string(),
        "-install_name".to_string(),
        install_name.clone(),
        "-Xlinker".to_string(),
        "-undefined".to_string(),
        "-Xlinker".to_string(),
        "dynamic_lookup".to_string(),
        "-Xlinker".to_string(),
        "-no_deduplicate".to_string(),
        "-L".to_string(),
        effective_sdk_path
            .join("usr/lib/swift")
            .display()
            .to_string(),
        "-F".to_string(),
        effective_sdk_path
            .join("System/Library/Frameworks")
            .display()
            .to_string(),
        "-Xlinker".to_string(),
        "-rpath".to_string(),
        "-Xlinker".to_string(),
        "/usr/lib/swift".to_string(),
    ];
    let tc_swift_lib = dev_dir
        .join("Toolchains/XcodeDefault.xctoolchain/usr/lib/swift")
        .join(plat_subdir);
    if tc_swift_lib.is_dir() {
        link_args.push("-L".into());
        link_args.push(tc_swift_lib.display().to_string());
    }
    if appex_api_only {
        link_args.push("-fapplication-extension".into());
    }
    link_args.push(rebind_obj.display().to_string());
    for obj_p in &compiled_obj_paths {
        link_args.push(obj_p.display().to_string());
    }
    link_args.push("-lobjc".into());
    link_args.push("-o".into());
    link_args.push(staged_dylib.display().to_string());

    opts.run.reach("link");
    let mut link_cmd = Command::new(&clang_bin);
    link_cmd.args(&link_args).env("DEVELOPER_DIR", &dev_dir);
    let link_res = finish_checked_output_limited(
        link_cmd,
        &clang_bin,
        &format!(
            "clang -dynamiclib hot-patch ({})",
            primary_entry.module_name
        ),
        &child_limits,
    )
    .map(|_| ());
    for obj_p in &compiled_obj_paths {
        let _ = fs::remove_file(obj_p);
    }
    if let Err(err) = link_res {
        let _ = fs::remove_file(&staged_dylib);
        return Err(err);
    }
    set_exec_permissions(&staged_dylib)?;
    let link_ms = t_link.elapsed().as_millis() as u64;

    // Step 3: Mach-O code signing via `xcloom-sign` before atomic publish
    let t_sign = Instant::now();
    let sign_opts = PureSignOptions {
        identifier: format!("io.xcloom.hot.{}.{patch_sha12}", primary_entry.module_name),
        team_id: opts.team_id.clone(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: opts.signing_material.clone(),
    };
    opts.run.reach("sign");
    if let Err(err) = opts
        .run
        .cancel
        .as_ref()
        .map_or(Ok(()), |c| c.check("hot-patch code signing"))
        .and_then(|()| sign_macho_file_pure(&staged_dylib, &sign_opts))
    {
        let _ = fs::remove_file(&staged_dylib);
        return Err(err);
    }
    fs::rename(&staged_dylib, &out_dylib).with_context(|| {
        format!(
            "atomically publishing hot-patch dylib {} -> {}",
            staged_dylib.display(),
            out_dylib.display()
        )
    })?;
    let sign_ms = t_sign.elapsed().as_millis() as u64;

    let dylib_bytes = fs::metadata(&out_dylib)?.len();
    let total_dur = t_total.elapsed();
    let primary_source = explicit_file_opt
        .or_else(|| compiled_files.first().cloned())
        .unwrap_or_default();

    // Drop immutable borrows of `index` before recording newly discovered `.swift` files so
    // subsequent hot reloads track their hashes and layouts.
    drop(dirty_targets);
    drop(explicit_new_file_target);
    drop(plat_targets);
    let additions: Vec<HotIndexAddition> = newly_discovered_by_target
        .into_iter()
        .flat_map(|(target_name, platform, files)| {
            files
                .into_iter()
                .map(move |(rel, hash, stored_props)| HotIndexAddition {
                    target_name: target_name.clone(),
                    platform: platform.clone(),
                    rel,
                    hash,
                    stored_props,
                })
        })
        .collect();
    let pending_index_additions = if opts.run.defer_index_additions {
        additions
    } else {
        if apply_index_additions(&mut index, &additions) {
            let _ = save_hot_index_if_changed(&index_path, &index);
        }
        Vec::new()
    };

    Ok(DirectHotPatchResult {
        engine: "direct".to_string(),
        module_name: primary_module_name,
        target_name: primary_target_name,
        source_file: primary_source,
        compiled_files,
        refreshed_modules,
        requires_full_rebuild: false,
        rebuild_reason: None,
        hot_ready: all_targets_hot_ready,
        patch_sha12,
        pending_index_additions,
        install_name,
        dylib_path: out_dylib,
        dylib_bytes,
        platform: primary_platform,
        triple: primary_triple,
        compile_ms,
        link_ms,
        sign_ms,
        total_ms: total_dur.as_millis() as u64,
        total_seconds: total_dur.as_secs_f64(),
    })
}

pub(super) fn persist_app_hot_index(
    opts: &MacosDirectBuildOptions,
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
    main_hot_entry: Option<DirectHotTargetEntry>,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    spm_compiled: &CompiledSpmGraphOut,
    app_paths: (&Path, &Path),
) {
    let tc = ctx.tc;
    let shared_module_cache = ctx.shared_module_cache;
    let (app_dir, app_exec_path) = app_paths;
    let mut hot_targets: Vec<DirectHotTargetEntry> = Vec::new();
    if let Some(entry) = main_hot_entry {
        hot_targets.push(entry);
    }
    for dep_art in built_deps.values() {
        if let Some(ref he) = dep_art.hot_entry {
            hot_targets.push(he.clone());
        }
    }
    for spm_art in spm_compiled.built_targets.values() {
        if let Some(ref he) = spm_art.hot_entry {
            let mut entry = he.clone();
            entry.app_bundle_path = app_dir.to_path_buf();
            entry.executable_path = app_exec_path.to_path_buf();
            hot_targets.push(entry);
        }
    }
    let hot_index_path = opts.work_dir.join("hot-index.json");
    let current_plat = tc.platform.as_str();
    if let Ok(raw_prev) = fs::read_to_string(&hot_index_path)
        && let Ok(prev_idx) = serde_json::from_str::<DirectHotIndex>(&raw_prev)
        && prev_idx.source_root == source_root
    {
        for mut prev_t in prev_idx.targets {
            if !prev_t.platform.eq_ignore_ascii_case(current_plat) {
                if prev_t.sdk_path.is_none() {
                    prev_t.sdk_path = Some(prev_idx.sdk_path.clone());
                }
                if prev_t.sdk_version.is_none() && !prev_idx.sdk_version.is_empty() {
                    prev_t.sdk_version = Some(prev_idx.sdk_version.clone());
                }
                hot_targets.push(prev_t);
            }
        }
    }
    let hot_index = DirectHotIndex {
        version: 2,
        source_root: source_root.to_path_buf(),
        developer_dir: tc.developer_dir.clone(),
        sdk_path: tc.sdk_path.clone(),
        sdk_version: tc.sdk_version.clone(),
        default_platform: tc.platform.as_str().to_string(),
        shared_module_cache: shared_module_cache.to_path_buf(),
        targets: hot_targets,
    };
    let _ = save_hot_index_if_changed(&hot_index_path, &hot_index);
}

#[cfg(test)]
mod hot_wave7_tests {
    use super::*;

    #[test]
    fn scrub_handles_raw_multiline_and_nested_interpolation_quotes() {
        let src = r###"
struct Card {
    var rawOne = #"hello " } var fake: Int"#
    var rawTwo = ##"has "# inside and } var fake2: Int"##
    var multi = """
        line with "quotes" and } var fake3: Int
        """
    var interp = "val: \(dict["a"] ?? #"fallback }"#)"
    var realProp: Int = 1
}
"###;
        let props = extract_nominal_stored_properties(src);
        let fields = props.get("Card").expect("Card fields");
        assert!(
            fields.iter().any(|f| f.contains("var realProp: Int")),
            "realProp missing after raw/multiline/interp strings: {fields:?}"
        );
        assert!(
            !fields.iter().any(|f| f.contains("fake")),
            "string contents leaked into stored properties: {fields:?}"
        );
    }

    #[test]
    fn retains_abi_relevant_attributes_and_storage_modifiers() {
        let base = "struct V { var count: Int = 0 }";
        let with_state = "struct V { @State var count: Int = 0 }";
        let with_binding = "struct V { @Binding var count: Int }";
        let with_published = "final class M { @Published var x: Int = 0 }";
        let without_published = "final class M { var x: Int = 0 }";
        let obs_class = "@Observable final class Store { var name: String = \"\" }";
        let plain_class = "final class Store { var name: String = \"\" }";
        let obs_ignored =
            "@Observable final class Store { @ObservationIgnored var name: String = \"\" }";
        let model_class = "@Model final class Item { var name: String = \"\" }";
        let strong_ref = "final class Owner { var child: Child? }";
        let weak_ref = "final class Owner { weak var child: Child? }";
        let unowned_ref = "final class Owner { unowned var child: Child }";
        let lazy_prop = "final class Owner { lazy var child: Child? = nil }";

        assert_ne!(
            extract_nominal_stored_properties(base),
            extract_nominal_stored_properties(with_state)
        );
        assert_ne!(
            extract_nominal_stored_properties(with_state),
            extract_nominal_stored_properties(with_binding)
        );
        assert_ne!(
            extract_nominal_stored_properties(with_published),
            extract_nominal_stored_properties(without_published)
        );
        assert_ne!(
            extract_nominal_stored_properties(obs_class),
            extract_nominal_stored_properties(plain_class)
        );
        assert_ne!(
            extract_nominal_stored_properties(obs_class),
            extract_nominal_stored_properties(obs_ignored)
        );
        assert_ne!(
            extract_nominal_stored_properties(model_class),
            extract_nominal_stored_properties(plain_class)
        );
        assert_ne!(
            extract_nominal_stored_properties(strong_ref),
            extract_nominal_stored_properties(weak_ref)
        );
        assert_ne!(
            extract_nominal_stored_properties(strong_ref),
            extract_nominal_stored_properties(unowned_ref)
        );
        assert_ne!(
            extract_nominal_stored_properties(strong_ref),
            extract_nominal_stored_properties(lazy_prop)
        );
    }

    #[test]
    fn classifies_unannotated_initializer_types_without_literal_false_positives() {
        let v1 = r#"
struct Settings {
    var title = "Hello"
    var count = 1
    var ratio = 1.5
    var enabled = false
    var accent = Color(red: 0.1, green: 0.2, blue: 0.3)
    var tags = ["alpha"]
    var scores = ["a": 1]
}
"#;
        let v2_same_types = r#"
struct Settings {
    var title = "World"
    var count = 42
    var ratio = 9.25
    var enabled = true
    var accent = Color(red: 0.9, green: 0.8, blue: 0.7)
    var tags = ["beta", "gamma"]
    var scores = ["z": 99]
}
"#;
        let v3_type_changed = r#"
struct Settings {
    var title = "World"
    var count = "one"
    var ratio = 9.25
    var enabled = true
    var accent = Color(red: 0.9, green: 0.8, blue: 0.7)
    var tags = ["beta", "gamma"]
    var scores = ["z": 99]
}
"#;
        let v4_float_changed = r#"
struct Settings {
    var title = "World"
    var count = 1.5
    var ratio = 9.25
    var enabled = true
    var accent = Color(red: 0.9, green: 0.8, blue: 0.7)
    var tags = ["beta", "gamma"]
    var scores = ["z": 99]
}
"#;
        assert_eq!(
            extract_nominal_stored_properties(v1),
            extract_nominal_stored_properties(v2_same_types),
            "literal value edits with identical inferred types must not trigger layout break"
        );
        assert_ne!(
            extract_nominal_stored_properties(v1),
            extract_nominal_stored_properties(v3_type_changed),
            "changing var count = 1 -> \"one\" must trigger layout break"
        );
        assert_ne!(
            extract_nominal_stored_properties(v1),
            extract_nominal_stored_properties(v4_float_changed),
            "changing var count = 1 -> 1.5 must trigger layout break"
        );
    }

    #[test]
    fn direct_hot_target_entry_hot_ready_defaults_false_for_legacy_json() {
        let legacy_json = r#"{
            "target_name": "App",
            "module_name": "App",
            "triple": "arm64-apple-ios18.0-simulator",
            "platform": "ios-simulator",
            "min_os": "18.0",
            "is_appex": false,
            "swift_files_rel": [],
            "extra_generated_swift": [],
            "base_flags": [],
            "header_dirs": [],
            "bridging_header": null,
            "dep_swiftmodule_dirs": [],
            "dep_modulemaps": [],
            "app_bundle_path": "/tmp/App.app",
            "executable_path": "/tmp/App.app/App"
        }"#;
        let parsed: DirectHotTargetEntry = serde_json::from_str(legacy_json).unwrap();
        assert!(!parsed.hot_ready);
    }
}
