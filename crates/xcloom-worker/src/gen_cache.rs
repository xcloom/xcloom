use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use xcloom_core::config::{is_ignored_workspace_dir_opts, WorkerRole, XCLoomRepoConfig};

use crate::{
    can_run_repo_shell_hook, is_dangerous_build_env_key, validate_repo_xcode_setting,
    validate_repo_xcode_setting_in_dirs,
};

pub const GEN_STAMP_FILENAME: &str = ".xcloom-gen-stamp";
pub const TREE_STATE_FILENAME: &str = ".xcloom-tree-state.json";
pub const GEN_SKIPPED_LOG_LINE: &str =
    "xcloom: project_generator skipped (structural stamp unchanged, preserving project mtime)\n";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return false;
    }
    !Path::new(rel).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

/// Normalize a manifest path to the `a/b/c` form a directory walk produces; `None` when
/// unsafe (absolute, `..`, NUL) or empty.
pub(crate) fn normalize_manifest_rel(raw: &str) -> Option<String> {
    let rel = raw.replace('\\', "/");
    if !is_safe_rel_path(&rel) {
        return None;
    }
    let parts: Vec<String> = Path::new(&rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// `("a/b", "c")` for `"a/b/c"`, `("", "c")` for `"c"`.
pub(crate) fn split_rel(rel: &str) -> (&str, &str) {
    rel.rsplit_once('/').unwrap_or(("", rel))
}

/// Open `path` as a `cap-std` directory handle, refusing a link at its last component.
/// Paths below the handle are resolved by `cap-std` and never leave it.
pub fn open_dir_nofollow(path: &Path) -> std::io::Result<cap_std::fs::Dir> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    Ok(cap_std::fs::Dir::from_std_file(f))
}

/// Open the worker's blob cache. Its own path may go through a link the operator set up; the
/// blobs below it are reached through the handle.
pub(crate) fn open_blob_cache(blob_cache_dir: &Path) -> Result<cap_std::fs::Dir> {
    cap_std::fs::Dir::open_ambient_dir(blob_cache_dir, cap_std::ambient_authority())
        .with_context(|| format!("opening blob cache {}", blob_cache_dir.display()))
}

/// Open the real directory `name` in `parent` without following a link. With `create`, a
/// file or link in its place is unlinked (never followed) and a missing directory created;
/// without it, anything but a real directory fails.
fn open_child_dir(parent: &cap_std::fs::Dir, name: &str, create: bool) -> Result<cap_std::fs::Dir> {
    use cap_fs_ext::DirExt;
    use std::io::ErrorKind;
    if name.is_empty() || name == "." || name == ".." {
        bail!("{name:?} is not a directory name");
    }
    let exists = match parent.symlink_metadata(name) {
        Ok(m) if m.is_dir() => true,
        Ok(_) if create => {
            parent
                .remove_file(name)
                .with_context(|| format!("removing {name} in the way of a directory"))?;
            false
        }
        Ok(_) => bail!("{name} is not a real directory"),
        Err(e) if e.kind() == ErrorKind::NotFound && create => false,
        Err(e) => return Err(e).with_context(|| format!("inspecting {name}")),
    };
    if !exists {
        match parent.create_dir(name) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating directory {name}")),
        }
    }
    parent
        .open_dir_nofollow(name)
        .with_context(|| format!("opening {name} (a link here is refused)"))
}

/// Directory handles below one root. The root is opened without following a link and every
/// directory below it one component at a time with `O_NOFOLLOW`, so no link a build planted,
/// at any depth, is ever traversed. The last directory opened is kept, since consecutive
/// files usually share it.
pub(crate) struct ConfinedTree {
    root: cap_std::fs::Dir,
    last: Option<(String, cap_std::fs::Dir)>,
}

impl ConfinedTree {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        let root = open_dir_nofollow(root)
            .with_context(|| format!("opening {} (a link here is refused)", root.display()))?;
        Ok(Self { root, last: None })
    }

    pub(crate) fn root(&self) -> &cap_std::fs::Dir {
        &self.root
    }

    /// The directory at the normalized relative path `rel` (`""` is the root). With
    /// `create`, files and links in the way are unlinked and missing directories created;
    /// without it, a missing directory or anything but a real directory fails.
    pub(crate) fn dir(&mut self, rel: &str, create: bool) -> Result<&cap_std::fs::Dir> {
        if rel.is_empty() {
            return Ok(&self.root);
        }
        if !matches!(&self.last, Some((r, _)) if r == rel) {
            self.last = None;
            let mut cur: Option<cap_std::fs::Dir> = None;
            for comp in rel.split('/') {
                let next = open_child_dir(cur.as_ref().unwrap_or(&self.root), comp, create)
                    .with_context(|| format!("on the way to {rel}"))?;
                cur = Some(next);
            }
            self.last = cur.map(|d| (rel.to_string(), d));
        }
        Ok(self.last.as_ref().map_or(&self.root, |(_, d)| d))
    }

    /// Drop the kept handle; call after removing a directory below the root.
    pub(crate) fn forget(&mut self) {
        self.last = None;
    }
}

fn normalize_rel_path(raw: &str) -> Option<String> {
    let slashed = raw.trim().replace('\\', "/");
    let stripped = slashed.trim_start_matches("./");
    if !is_safe_rel_path(stripped) {
        return None;
    }
    let mut parts = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str()?;
                if s.is_empty() {
                    return None;
                }
                parts.push(s);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn atomic_write_bytes(dst: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("xcloom-state");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!("{fname}.tmp.{}.{seq}", std::process::id()));
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing temporary file {}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

fn is_skipped_stamp_walk_entry(name: &str) -> bool {
    is_ignored_workspace_dir_opts(name, false)
        || name == "project.xcworkspace"
        || name == GEN_STAMP_FILENAME
        || name.starts_with(".xcloom-gen-stamp.")
        || name == TREE_STATE_FILENAME
        || name.starts_with(".xcloom-tree-state.json.")
        || name.starts_with(".xcloom-sync-tmp-")
}

fn is_structural_config_path(rel_path: &str, fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    matches!(
        fname,
        ".xcloom.json"
            | ".velox.json"
            | "project.yml"
            | "project.yaml"
            | "Project.swift"
            | "Workspace.swift"
            | "Tuist.swift"
            | "Package.resolved"
            | ".xcode-version"
            | "Podfile"
            | "Podfile.lock"
            | "Cartfile"
            | "Cartfile.resolved"
            | "Gemfile"
            | "Gemfile.lock"
            | "Mintfile"
            | ".tuist-version"
    ) || lower == "package.swift"
        || (lower.starts_with("package@swift-") && lower.ends_with(".swift"))
        || lower.ends_with(".xcconfig")
        || rel_path.starts_with("Tuist/ProjectDescriptionHelpers/")
        || rel_path.contains("/Tuist/ProjectDescriptionHelpers/")
}

fn extract_referenced_generator_files(src_dir: &Path, generator_cmd: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let trimmed = generator_cmd.trim().trim_matches(|c| c == '"' || c == '\'');
    if let Some(norm) = normalize_rel_path(trimmed)
        && fs::symlink_metadata(src_dir.join(&norm))
            .map(|m| m.is_file())
            .unwrap_or(false)
    {
        out.insert(norm);
    }
    for tok in generator_cmd.split(|c: char| {
        c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '=' | '"' | '\'')
    }) {
        if let Some(norm) = normalize_rel_path(tok)
            && fs::symlink_metadata(src_dir.join(&norm))
                .map(|m| m.is_file())
                .unwrap_or(false)
        {
            out.insert(norm);
        }
    }
    out
}

const MAX_XCODEGEN_INCLUDE_DEPTH: usize = 8;
const MAX_XCODEGEN_INCLUDE_FILES: usize = 256;
const MAX_STAMP_SPEC_BYTES: u64 = 8 * 1024 * 1024;
/// Environment variables whose *values* feed the generator stamp (in addition to any
/// `${VAR}` referenced from the XcodeGen spec closure).
const STAMP_ENV_EXACT: &[&str] = &["DEVELOPER_DIR", "SDKROOT", "TOOLCHAINS"];
const STAMP_ENV_PREFIXES: &[&str] = &["XCODEGEN_", "TUIST_"];
/// Generator tools fingerprinted by PATH lookup even when not the first word of a command.
const KNOWN_GENERATOR_TOOLS: &[&str] = &[
    "xcodegen",
    "tuist",
    "pod",
    "mint",
    "carthage",
    "bundle",
    "xcodebuild",
    "swift",
];

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let (mut in_single, mut in_double) = (false, false);
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn yaml_scalar(raw: &str) -> Option<String> {
    let t = raw
        .trim()
        .trim_end_matches(',')
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Parse a YAML flow value of an XcodeGen `include:` (`a.yml`, `[a.yml, {path: b.yml}]`).
fn parse_flow_include_items(raw: &str, out: &mut Vec<String>) {
    let s = raw.trim();
    let inner = match s.strip_prefix('[') {
        Some(rest) => rest.trim_end().trim_end_matches(']'),
        None => s,
    };
    let mut depth = 0i32;
    let mut cur = String::new();
    let mut parts = Vec::new();
    for ch in inner.chars() {
        match ch {
            '{' => {
                depth += 1;
                cur.push(ch);
            }
            '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    parts.push(cur);
    for part in parts {
        let p = part.trim();
        if let Some(body) = p.strip_prefix('{') {
            for kv in body.trim_end_matches('}').split(',') {
                if let Some((k, v)) = kv.split_once(':')
                    && k.trim() == "path"
                {
                    out.extend(yaml_scalar(v));
                }
            }
        } else {
            out.extend(yaml_scalar(p));
        }
    }
}

/// Extract the raw paths named by a top-level XcodeGen `include:` key (list, flow list,
/// single scalar, and `- path: x.yml` mapping forms). Line-based on purpose: it only has to
/// find file names for hashing, never to interpret the spec.
fn parse_xcodegen_includes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in text.lines() {
        let line = strip_yaml_comment(raw).trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if top_level && !line.starts_with('-') {
            in_block = false;
            if let Some(rest) = line.strip_prefix("include:") {
                if rest.trim().is_empty() {
                    in_block = true;
                } else {
                    parse_flow_include_items(rest, &mut out);
                }
            }
            continue;
        }
        if !in_block {
            continue;
        }
        let trimmed = line.trim_start();
        let is_item = trimmed.starts_with('-');
        let item = trimmed
            .strip_prefix('-')
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if let Some(v) = item.strip_prefix("path:") {
            out.extend(yaml_scalar(v));
        } else if is_item {
            if item.starts_with('{') || item.starts_with('[') {
                parse_flow_include_items(item, &mut out);
            } else if !item.contains(": ") && !item.ends_with(':') {
                out.extend(yaml_scalar(item));
            }
        }
    }
    out
}

/// Lexically resolve `inc` relative to `base_dir_rel`, refusing absolute, `~`, `$VAR` and
/// root-escaping paths.
fn join_confined_rel(base_dir_rel: &str, inc: &str) -> Option<String> {
    let inc = inc.replace('\\', "/");
    if inc.is_empty()
        || inc.contains('$')
        || inc.contains('\0')
        || inc.starts_with('/')
        || inc.starts_with('~')
    {
        return None;
    }
    let mut parts: Vec<&str> = base_dir_rel.split('/').filter(|s| !s.is_empty()).collect();
    for comp in inc.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Read a regular file at `rel` only if its canonical path stays inside `canon_root`.
fn read_confined_file(src_dir: &Path, canon_root: &Path, rel: &str) -> Option<Vec<u8>> {
    let canon = fs::canonicalize(src_dir.join(rel)).ok()?;
    if !canon.starts_with(canon_root) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > MAX_STAMP_SPEC_BYTES {
        return None;
    }
    fs::read(&canon).ok()
}

/// Transitive closure of XcodeGen spec files (roots + `include:`d files), path-confined to
/// `src_dir`, bounded in depth and count. Returns `rel_path -> content`.
fn collect_xcodegen_spec_closure(
    src_dir: &Path,
    roots: &BTreeSet<String>,
) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(canon_root) = fs::canonicalize(src_dir) else {
        return out;
    };
    let mut queue: Vec<(String, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((rel, depth)) = queue.pop() {
        if out.contains_key(&rel) || out.len() >= MAX_XCODEGEN_INCLUDE_FILES {
            continue;
        }
        let Some(bytes) = read_confined_file(src_dir, &canon_root, &rel) else {
            continue;
        };
        if depth < MAX_XCODEGEN_INCLUDE_DEPTH {
            let text = String::from_utf8_lossy(&bytes);
            let base_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            for inc in parse_xcodegen_includes(&text) {
                if let Some(child) = join_confined_rel(base_dir, &inc) {
                    queue.push((child, depth + 1));
                }
            }
        }
        out.insert(rel, bytes);
    }
    out
}

/// A spec file written this soon after `project.pbxproj` came from the same checkout, copy, or
/// generator script; only its content, compared with [`SpecRecord`], can show a later edit.
const SAME_WRITE_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

/// Cache subdirectory holding one [`SpecRecord`] per project directory.
const SPEC_RECORD_DIR: &str = "xcodegen-spec-records";

/// SHA-256 digests of the generated `project.pbxproj` files and of each XcodeGen spec file, saved
/// the last time the spec was found older than the project it generated.
#[derive(Debug, Default, PartialEq, Eq)]
struct SpecRecord {
    pbxproj: String,
    specs: BTreeMap<String, String>,
}

impl SpecRecord {
    fn encode(&self) -> String {
        let mut out = format!("pbxproj {}\n", self.pbxproj);
        for (rel, digest) in &self.specs {
            out.push_str(&format!("spec {digest} {rel}\n"));
        }
        out
    }

    fn decode(raw: &str) -> Option<Self> {
        let mut rec = SpecRecord::default();
        for line in raw.lines() {
            match line.split_once(' ')? {
                ("pbxproj", d) => rec.pbxproj = d.to_string(),
                ("spec", rest) => {
                    let (d, rel) = rest.split_once(' ')?;
                    rec.specs.insert(rel.to_string(), d.to_string());
                }
                _ => return None,
            }
        }
        (!rec.pbxproj.is_empty()).then_some(rec)
    }
}

fn spec_record_dir() -> PathBuf {
    xcloom_core::cache_root::cache_root().join(SPEC_RECORD_DIR)
}

/// Spec files (`project.yml` and what it `include:`s) changed since the `.xcodeproj` was
/// generated.
///
/// A spec file newer than `project.pbxproj` counts as changed when its content differs from the
/// last [`SpecRecord`] taken for the same `project.pbxproj` bytes, or, without such a record, when
/// it is newer by more than [`SAME_WRITE_WINDOW`]. A touched but unchanged spec, or one written a
/// few milliseconds after the project by the same checkout, does not count. With `save`, a fresh
/// result updates the record in `record_dir`.
fn stale_xcodegen_project_files(
    src_dir: &Path,
    record_dir: &Path,
    save: bool,
) -> Option<Vec<String>> {
    let spec = ["project.yml", "project.yaml"]
        .into_iter()
        .find(|name| src_dir.join(name).is_file())?;
    let mut pbxprojs: Vec<PathBuf> = fs::read_dir(src_dir)
        .ok()?
        .flatten()
        .map(|e| e.path().join("project.pbxproj"))
        .filter(|p| {
            p.parent()
                .and_then(|d| d.extension())
                .and_then(|s| s.to_str())
                == Some("xcodeproj")
                && p.is_file()
        })
        .collect();
    pbxprojs.sort();
    let pbxproj_mtime = pbxprojs
        .iter()
        .filter_map(|p| fs::metadata(p).ok()?.modified().ok())
        .min()?;
    let mut pbx_hasher = Sha256::new();
    for p in &pbxprojs {
        let bytes = fs::read(p).ok()?;
        pbx_hasher.update((bytes.len() as u64).to_le_bytes());
        pbx_hasher.update(&bytes);
    }
    let roots = BTreeSet::from([spec.to_string()]);
    let current = SpecRecord {
        pbxproj: hex::encode(pbx_hasher.finalize()),
        specs: collect_xcodegen_spec_closure(src_dir, &roots)
            .into_iter()
            .map(|(rel, bytes)| (rel, hex::encode(Sha256::digest(&bytes))))
            .collect(),
    };
    let key = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let record_path = record_dir.join(format!(
        "{}.txt",
        xcloom_core::config::repo_id_for_dir(&key)
    ));
    let previous = fs::read_to_string(&record_path)
        .ok()
        .and_then(|raw| SpecRecord::decode(&raw))
        .filter(|r| r.pbxproj == current.pbxproj);

    let changed: Vec<String> = current
        .specs
        .iter()
        .filter(|(rel, digest)| {
            let Ok(mtime) = fs::metadata(src_dir.join(rel)).and_then(|m| m.modified()) else {
                return false;
            };
            if mtime <= pbxproj_mtime {
                return false;
            }
            match &previous {
                Some(prev) => prev.specs.get(*rel) != Some(*digest),
                None => mtime > pbxproj_mtime + SAME_WRITE_WINDOW,
            }
        })
        .map(|(rel, _)| rel.clone())
        .collect();
    if !changed.is_empty() {
        return Some(changed);
    }
    if save && previous.as_ref() != Some(&current) {
        let _ = fs::create_dir_all(record_dir);
        let _ = atomic_write_bytes(&record_path, current.encode().as_bytes());
    }
    None
}

/// Warning text when an XcodeGen spec (`project.yml` or a file it `include:`s) changed after the
/// checked-in `.xcodeproj` was generated, so builds would read stale project settings. `None` when
/// there is no `project.yml`, no generated `.xcodeproj`, or the project is up to date.
pub fn stale_xcodegen_project_warning(src_dir: &Path) -> Option<String> {
    stale_xcodegen_warning_in(src_dir, &spec_record_dir(), true)
}

fn stale_xcodegen_warning_in(src_dir: &Path, record_dir: &Path, save: bool) -> Option<String> {
    let newer = stale_xcodegen_project_files(src_dir, record_dir, save)?;
    Some(format!(
        "XCLOOM-XCODEGEN-STALE: {} changed after the .xcodeproj was generated; this build reads the old project. Run `xcodegen generate` in {} (or set \"project_generator\": \"xcodegen generate\" in .xcloom.json)",
        newer.join(", "),
        src_dir.display()
    ))
}

/// Config-aware stale XcodeGen warning: when `.xcloom.json` already configures `project_generator`,
/// never tell the user to set it. Under normal runs `project_generator` runs automatically (so no
/// warning is emitted); under `--untrusted-pr` or `--dry-run`, state accurately why it did not run.
pub fn stale_xcodegen_project_warning_for_config(
    src_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
    dry_run: bool,
) -> Option<String> {
    stale_xcodegen_warning_for_config_in(src_dir, vcfg, untrusted_pr, dry_run, &spec_record_dir())
}

/// [`stale_xcodegen_project_warning_for_config`] keeping its [`SpecRecord`]s in `record_dir`.
/// A `--dry-run` reads the record but never writes it.
fn stale_xcodegen_warning_for_config_in(
    src_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
    dry_run: bool,
    record_dir: &Path,
) -> Option<String> {
    let has_generator = vcfg.is_some_and(|c| !c.project_generator.trim().is_empty());
    if !has_generator {
        return stale_xcodegen_warning_in(src_dir, record_dir, !dry_run);
    }
    if !untrusted_pr && !dry_run {
        return None;
    }
    let newer = stale_xcodegen_project_files(src_dir, record_dir, !dry_run)?;
    if untrusted_pr {
        Some(format!(
            "XCLOOM-XCODEGEN-STALE: {} changed after the .xcodeproj was generated; project_generator is disabled under --untrusted-pr, so this build reads the checked-in project.",
            newer.join(", ")
        ))
    } else {
        Some(format!(
            "XCLOOM-XCODEGEN-STALE: {} changed after the .xcodeproj was generated; project_generator is configured and will run on a real build (skipped under --dry-run).",
            newer.join(", ")
        ))
    }
}

fn collect_env_refs(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(i) = rest.find("${") {
        let after = &rest[i + 2..];
        let Some(end) = after.find('}') else {
            break;
        };
        let name = &after[..end];
        if !name.is_empty()
            && name.len() <= 128
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            out.insert(name.to_string());
        }
        rest = &after[end + 1..];
    }
}

#[cfg(unix)]
fn is_executable_meta(meta: &fs::Metadata) -> bool {
    meta.is_file() && metadata_mode_bits(meta) & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable_meta(meta: &fs::Metadata) -> bool {
    meta.is_file()
}

/// Fingerprint (`canonical path | size | mtime`) of generator executables named in
/// `generator_cmd`, resolved via the absolute entries of the job's `PATH`. Nothing is executed,
/// and executables living inside `src_dir` are skipped (repo-controlled; their content is
/// already hashed when referenced by relative path).
fn generator_tool_fingerprints(
    src_dir: &Path,
    generator_cmd: &str,
    env: &HashMap<String, String>,
) -> BTreeMap<String, String> {
    let strip_q = |t: &str| t.trim_matches(|c| c == '"' || c == '\'').to_string();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for segment in generator_cmd.split([';', '&', '|', '\n', '(', ')']) {
        if let Some(first) = segment.split_whitespace().find(|t| !t.contains('=')) {
            names.insert(strip_q(first));
        }
    }
    for tok in generator_cmd
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '"' | '\''))
    {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if KNOWN_GENERATOR_TOOLS.contains(&base) {
            names.insert(tok.to_string());
        }
    }
    let canon_root = fs::canonicalize(src_dir).ok();
    let path_dirs: Vec<PathBuf> = env
        .get("PATH")
        .map(|p| {
            p.split(':')
                .map(PathBuf::from)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();

    let mut out = BTreeMap::new();
    for name in names {
        if name.is_empty() {
            continue;
        }
        let candidate = if name.contains('/') {
            Some(PathBuf::from(&name)).filter(|p| p.is_absolute())
        } else {
            path_dirs.iter().map(|d| d.join(&name)).find(|p| {
                fs::metadata(p)
                    .map(|m| is_executable_meta(&m))
                    .unwrap_or(false)
            })
        };
        let Some(cand) = candidate else {
            continue;
        };
        let Ok(canon) = fs::canonicalize(&cand) else {
            continue;
        };
        if canon_root
            .as_deref()
            .is_some_and(|root| canon.starts_with(root))
        {
            continue;
        }
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        if !is_executable_meta(&meta) {
            continue;
        }
        let (secs, nsec) = metadata_mtime_pair(&meta);
        out.insert(
            name,
            format!("{}|{}|{secs}.{nsec}", canon.display(), meta.len()),
        );
    }
    out
}

#[cfg(unix)]
fn metadata_mode_bits(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn metadata_mode_bits(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
fn metadata_mtime_pair(meta: &fs::Metadata) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.mtime(), meta.mtime_nsec())
}

#[cfg(not(unix))]
fn metadata_mtime_pair(meta: &fs::Metadata) -> (i64, i64) {
    match meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
    {
        Some(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
        None => (0, 0),
    }
}

/// Compute a deterministic SHA-256 structural stamp over:
/// 1. `generator_cmd.trim()`
/// 2. Exact byte contents (SHA-256) of structural build/config files in `src_dir` (`.xcloom.json`,
///    `.velox.json`, `project.yml`, `Project.swift`, `Tuist/ProjectDescriptionHelpers/**`,
///    `Package.swift`, `Package.resolved`, `*.xcconfig`, `.xcode-version`, plus any relative
///    script/config path referenced inside `generator_cmd`, e.g. `scripts/gen.sh`).
/// 3. Source paths and execute bits, plus generated project manifests and shared schemes.
///
/// 4. Contents of the transitive XcodeGen `include:` closure of `project.yml` / `project.yaml`
///    (and any `.yml` referenced by `generator_cmd`), path-confined to `src_dir`.
/// 5. Values of generator-relevant environment variables (`DEVELOPER_DIR`, `SDKROOT`,
///    `TOOLCHAINS`, `XCODEGEN_*`, `TUIST_*`, and every `${VAR}` used in the spec closure).
/// 6. A fingerprint (canonical path, size, mtime) of generator executables found on `PATH`
///    outside `src_dir` (never executed).
///
/// Editing code inside an existing `.swift` file preserves the exact same stamp, while adding,
/// renaming, deleting, `chmod +x`-ing any file or editing `project.yml`/`gen.sh`/`.xcconfig`
/// (or `Podfile`/`Podfile.lock`/an included spec) immediately produces a distinct stamp.
///
/// Uses the current process environment; see [`compute_project_generator_stamp_with_env`].
pub fn compute_project_generator_stamp(src_dir: &Path, generator_cmd: &str) -> Result<String> {
    let env: HashMap<String, String> = std::env::vars().collect();
    compute_project_generator_stamp_with_env(src_dir, generator_cmd, &env)
}

/// [`compute_project_generator_stamp`] against an explicit environment (the one the generator
/// will actually run with).
pub fn compute_project_generator_stamp_with_env(
    src_dir: &Path,
    generator_cmd: &str,
    env: &HashMap<String, String>,
) -> Result<String> {
    let referenced_files = extract_referenced_generator_files(src_dir, generator_cmd);
    let mut tree_entries: BTreeMap<String, u32> = BTreeMap::new();
    let mut symlink_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut config_hashes: BTreeMap<String, [u8; 32]> = BTreeMap::new();

    if src_dir.is_dir() {
        let mut stack = vec![(src_dir.to_path_buf(), false)];
        while let Some((cur, in_project)) = stack.pop() {
            let entries = fs::read_dir(&cur)
                .with_context(|| format!("reading directory {} for gen stamp", cur.display()))?;
            for ent in entries {
                let ent = ent?;
                let fname_os = ent.file_name();
                let fname = fname_os.to_string_lossy();
                // A restored project or scheme can silently move a test to a different target.
                // Only traverse shared graph inputs, never user data or SwiftPM resolution state.
                if in_project {
                    if !matches!(
                        fname.as_ref(),
                        "project.pbxproj"
                            | "project.xcproj"
                            | "contents.xcworkspacedata"
                            | "xcshareddata"
                            | "xcschemes"
                    ) && !fname.ends_with(".xcscheme")
                    {
                        continue;
                    }
                } else if is_skipped_stamp_walk_entry(&fname) {
                    continue;
                }
                let p = ent.path();
                let smeta = fs::symlink_metadata(&p)
                    .with_context(|| format!("inspecting metadata of {}", p.display()))?;
                let rel_s = p
                    .strip_prefix(src_dir)
                    .unwrap_or(&p)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");

                if smeta.file_type().is_symlink() {
                    let target = fs::read_link(&p)
                        .map(|t| t.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    symlink_entries.insert(rel_s, target);
                } else if smeta.is_dir() {
                    let bundle = fname.ends_with(".xcodeproj") || fname.ends_with(".xcworkspace");
                    stack.push((p, in_project || bundle));
                } else if smeta.is_file() {
                    let exec_bits = metadata_mode_bits(&smeta) & 0o111;
                    if in_project
                        || is_structural_config_path(&rel_s, &fname)
                        || referenced_files.contains(&rel_s)
                    {
                        let bytes = fs::read(&p)
                            .with_context(|| format!("reading config file {}", p.display()))?;
                        let digest: [u8; 32] = Sha256::digest(&bytes).into();
                        config_hashes.insert(rel_s.clone(), digest);
                    }
                    tree_entries.insert(rel_s, exec_bits);
                }
            }
        }
    }

    for ref_rel in &referenced_files {
        if !config_hashes.contains_key(ref_rel) {
            let p = src_dir.join(ref_rel);
            if let Ok(bytes) = fs::read(&p) {
                let digest: [u8; 32] = Sha256::digest(&bytes).into();
                config_hashes.insert(ref_rel.clone(), digest);
            }
        }
    }

    let mut spec_roots: BTreeSet<String> = ["project.yml", "project.yaml"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    spec_roots.extend(
        referenced_files
            .iter()
            .filter(|r| r.ends_with(".yml") || r.ends_with(".yaml"))
            .cloned(),
    );
    let spec_closure = collect_xcodegen_spec_closure(src_dir, &spec_roots);
    let mut env_names: BTreeSet<String> = STAMP_ENV_EXACT.iter().map(|s| s.to_string()).collect();
    env_names.extend(
        env.keys()
            .filter(|k| STAMP_ENV_PREFIXES.iter().any(|p| k.starts_with(p)))
            .cloned(),
    );
    for bytes in spec_closure.values() {
        collect_env_refs(&String::from_utf8_lossy(bytes), &mut env_names);
    }
    let tool_prints = generator_tool_fingerprints(src_dir, generator_cmd, env);

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-gen-stamp-v2\n");
    let mut put = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    put(b"spec-closure");
    for (rel, bytes) in &spec_closure {
        put(rel.as_bytes());
        put(&Sha256::digest(bytes));
    }
    put(b"env");
    for name in &env_names {
        put(name.as_bytes());
        match env.get(name) {
            Some(v) => {
                put(b"=");
                put(v.as_bytes());
            }
            None => put(b"unset"),
        }
    }
    put(b"tools");
    for (name, print) in &tool_prints {
        put(name.as_bytes());
        put(print.as_bytes());
    }

    let cmd_trimmed = generator_cmd.trim().as_bytes();
    hasher.update((cmd_trimmed.len() as u64).to_le_bytes());
    hasher.update(cmd_trimmed);

    hasher.update((config_hashes.len() as u64).to_le_bytes());
    for (rel, digest) in &config_hashes {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(digest);
    }

    hasher.update((tree_entries.len() as u64).to_le_bytes());
    for (rel, exec_bits) in &tree_entries {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(exec_bits.to_le_bytes());
    }

    hasher.update((symlink_entries.len() as u64).to_le_bytes());
    for (rel, target) in &symlink_entries {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update((target.len() as u64).to_le_bytes());
        hasher.update(target.as_bytes());
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Container discovery only. The Direct parser and restricted workers decide
/// independently which formats they can read.
pub fn is_complete_xcodeproj(path: &Path) -> bool {
    path.join("project.pbxproj").is_file() || path.join("project.xcproj").is_file()
}

/// Check whether the target Xcode project or workspace manifest
/// already exists on disk inside `src_dir`.
pub fn has_generated_xcode_container(src_dir: &Path, workspace: &str, project: &str) -> bool {
    let ws = workspace.trim();
    let pj = project.trim();

    if !ws.is_empty() || !pj.is_empty() {
        let ws_ok = ws.is_empty()
            || (is_safe_rel_path(ws)
                && src_dir.join(ws).join("contents.xcworkspacedata").is_file());
        let pj_ok =
            pj.is_empty() || (is_safe_rel_path(pj) && is_complete_xcodeproj(&src_dir.join(pj)));
        return ws_ok && pj_ok;
    }

    ["", "ios", "iosApp", "apple", "macos"]
        .into_iter()
        .filter_map(|dir| fs::read_dir(src_dir.join(dir)).ok())
        .flatten()
        .flatten()
        .any(|entry| {
            let path = entry.path();
            match path.extension().and_then(|s| s.to_str()) {
                Some("xcworkspace") => {
                    !path.ends_with("project.xcworkspace")
                        && path.join("contents.xcworkspacedata").is_file()
                }
                Some("xcodeproj") => {
                    !path.ends_with("Pods.xcodeproj") && is_complete_xcodeproj(&path)
                }
                _ => false,
            }
        })
}

pub fn read_project_generator_stamp(src_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(src_dir.join(GEN_STAMP_FILENAME)).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub fn write_project_generator_stamp(src_dir: &Path, stamp: &str) -> Result<()> {
    let payload = format!("{}\n", stamp.trim());
    atomic_write_bytes(&src_dir.join(GEN_STAMP_FILENAME), payload.as_bytes())
}

/// Evaluate the structural stamp + container existence invariant and either skip `runner`
/// (returning `Ok(false)`) or execute `runner` and persist the updated `.xcloom-gen-stamp`
/// atomically (returning `Ok(true)`). The stamp uses the current process environment.
pub fn run_or_skip_project_generator_with<F>(
    src_dir: &Path,
    generator_cmd: &str,
    workspace: &str,
    project: &str,
    runner: F,
) -> Result<bool>
where
    F: FnOnce(&Path, &str) -> Result<()>,
{
    let env: HashMap<String, String> = std::env::vars().collect();
    run_or_skip_project_generator_with_env(src_dir, generator_cmd, workspace, project, &env, runner)
}

/// The read-only preview and the generator lock holder use the same freshness test.
pub(crate) fn generated_project_is_current(
    src_dir: &Path,
    command: &str,
    workspace: &str,
    project: &str,
    env: &HashMap<String, String>,
) -> Result<bool> {
    let stamp = compute_project_generator_stamp_with_env(src_dir, command.trim(), env)?;
    Ok(
        read_project_generator_stamp(src_dir).as_deref() == Some(stamp.as_str())
            && has_generated_xcode_container(src_dir, workspace, project),
    )
}

fn acquire_project_generator_lock(src_dir: &Path) -> Option<crate::worktree_cache::ActivityLock> {
    let lock_key_dir = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let repo_id = xcloom_core::config::repo_id_for_dir(&lock_key_dir);
    let lock_path = xcloom_core::cache_root::cache_root()
        .join("gen-locks")
        .join(format!("{repo_id}.lock"));
    crate::worktree_cache::ActivityLock::exclusive_blocking(&lock_path)
}

/// Recompute and rewrite `.xcloom-gen-stamp` under the generator lock when a stamp exists
/// (e.g. after `pod install` updates the generated project), returning `Ok(true)` if refreshed.
pub fn refresh_project_generator_stamp_if_present(
    src_dir: &Path,
    generator_cmd: &str,
    env: &HashMap<String, String>,
) -> Result<bool> {
    let trimmed_cmd = generator_cmd.trim();
    let stamp_path = src_dir.join(GEN_STAMP_FILENAME);
    let has_stamp = || fs::symlink_metadata(&stamp_path).is_ok_and(|m| m.is_file());
    if trimmed_cmd.is_empty() || !has_stamp() {
        return Ok(false);
    }
    let _gen_lock = acquire_project_generator_lock(src_dir);
    if !has_stamp() {
        return Ok(false);
    }
    let post_stamp = compute_project_generator_stamp_with_env(src_dir, trimmed_cmd, env)?;
    write_project_generator_stamp(src_dir, &post_stamp)?;
    Ok(true)
}

/// [`run_or_skip_project_generator_with`] whose stamp is computed against `env` (the
/// environment the generator runs with).
pub fn run_or_skip_project_generator_with_env<F>(
    src_dir: &Path,
    generator_cmd: &str,
    workspace: &str,
    project: &str,
    env: &HashMap<String, String>,
    runner: F,
) -> Result<bool>
where
    F: FnOnce(&Path, &str) -> Result<()>,
{
    let trimmed_cmd = generator_cmd.trim();
    if trimmed_cmd.is_empty() {
        return Ok(false);
    }
    let _gen_lock = acquire_project_generator_lock(src_dir);

    if generated_project_is_current(src_dir, trimmed_cmd, workspace, project, env)? {
        return Ok(false);
    }

    // Clear any prior stamp before invoking the generator so a partial/failed run can never look fresh.
    let _ = fs::remove_file(src_dir.join(GEN_STAMP_FILENAME));
    runner(src_dir, trimmed_cmd)?;

    let post_stamp = compute_project_generator_stamp_with_env(src_dir, trimmed_cmd, env)?;
    write_project_generator_stamp(src_dir, &post_stamp)?;
    Ok(true)
}

/// Run `project_generator` via `/bin/bash -c` unless `.xcloom-gen-stamp` matches AND the target
/// `.xcodeproj/project.pbxproj` or `.xcworkspace/contents.xcworkspacedata` already exists on disk.
/// Returns `Ok(true)` when executed, `Ok(false)` when skipped.
pub fn run_or_skip_project_generator(
    src_dir: &Path,
    generator_cmd: &str,
    workspace: &str,
    project: &str,
    build_env: &HashMap<String, String>,
) -> Result<bool> {
    run_or_skip_project_generator_with_env(
        src_dir,
        generator_cmd,
        workspace,
        project,
        build_env,
        |cwd, cmd| {
            let mut proc = Command::new("/bin/bash");
            proc.args(["-c", cmd])
                .current_dir(cwd)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            crate::apply_clean_build_env(&mut proc, build_env);
            let out = proc
                .output()
                .with_context(|| format!("starting project_generator '{generator_cmd}'"))?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !out.status.success() {
                return Err(ProjectGeneratorFailed::new(generator_cmd, out.status, &stderr).into());
            }
            // The generator's warnings still reach the terminal, as when it inherited stderr.
            if !stderr.trim().is_empty() {
                eprint!("{stderr}");
            }
            Ok(())
        },
    )
}

/// Most lines of the generator's stderr an error keeps.
const GENERATOR_STDERR_MAX_LINES: usize = 20;
/// Most bytes of the generator's stderr an error keeps.
const GENERATOR_STDERR_MAX_BYTES: usize = 2048;

/// `project_generator` (such as `xcodegen generate`) exited unsuccessfully. Carries the first
/// lines of what it wrote to stderr, so `--json` and MCP results show why: the generator's own
/// stderr goes to the terminal of whoever started XCLoom, which an agent talking to the MCP
/// server never sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectGeneratorFailed {
    /// The configured command, as written in `.xcloom.json`.
    pub command: String,
    /// `exit 1`, or `killed by signal 9`.
    pub status: String,
    /// The first non-blank lines of stderr, ANSI colours removed, capped at
    /// [`GENERATOR_STDERR_MAX_LINES`] lines and [`GENERATOR_STDERR_MAX_BYTES`] bytes. Empty when
    /// the generator wrote nothing.
    pub stderr_head: String,
}

impl ProjectGeneratorFailed {
    pub fn new(command: &str, status: std::process::ExitStatus, stderr: &str) -> Self {
        use std::os::unix::process::ExitStatusExt;
        let status = match (status.code(), status.signal()) {
            (Some(code), _) => format!("exit {code}"),
            (None, Some(sig)) => format!("killed by signal {sig}"),
            (None, None) => "failed".to_string(),
        };
        Self {
            command: command.trim().to_string(),
            status,
            stderr_head: generator_stderr_head(stderr),
        }
    }

    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }

    /// Why the build stopped, for the error's `likely_cause`.
    pub fn likely_cause(&self) -> String {
        let said = match self.stderr_head.lines().find(|l| !l.trim().is_empty()) {
            Some(line) => format!(" It reported \"{}\".", line.trim()),
            None => " It wrote nothing to stderr.".to_string(),
        };
        format!(
            "The project generator `{}` failed before any build engine ran, so another --engine fails the same way.{said} Fix the project spec (project.yml for XcodeGen) and build again.",
            self.command
        )
    }

    /// The command that shows the generator's full output: the generator itself.
    pub fn next_command(&self) -> String {
        self.command.clone()
    }
}

impl std::fmt::Display for ProjectGeneratorFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "project_generator '{}' failed ({})",
            self.command, self.status
        )?;
        if !self.stderr_head.is_empty() {
            write!(f, ": {}", self.stderr_head)?;
        }
        Ok(())
    }
}

impl std::error::Error for ProjectGeneratorFailed {}

/// The first lines of a generator's stderr for an error message: ANSI escape sequences removed,
/// leading and trailing blank lines dropped, line ends trimmed, cut at
/// [`GENERATOR_STDERR_MAX_LINES`] lines or [`GENERATOR_STDERR_MAX_BYTES`] bytes (on a character
/// boundary), with `...` when anything was cut.
fn generator_stderr_head(stderr: &str) -> String {
    let plain = strip_ansi_escapes(stderr);
    let lines: Vec<&str> = plain.lines().map(str::trim_end).collect();
    let start = lines
        .iter()
        .position(|l| !l.is_empty())
        .unwrap_or(lines.len());
    let end = lines
        .iter()
        .rposition(|l| !l.is_empty())
        .map_or(start, |i| i + 1);
    let kept = &lines[start..end];
    let mut head = kept
        .iter()
        .take(GENERATOR_STDERR_MAX_LINES)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    let mut cut = kept.len() > GENERATOR_STDERR_MAX_LINES;
    if head.len() > GENERATOR_STDERR_MAX_BYTES {
        let mut at = GENERATOR_STDERR_MAX_BYTES;
        while !head.is_char_boundary(at) {
            at -= 1;
        }
        head.truncate(at);
        cut = true;
    }
    if cut {
        head.push_str("\n...");
    }
    head
}

/// `s` without ANSI CSI escape sequences (`ESC [ ... <letter>`), which XcodeGen uses for colour.
fn strip_ansi_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeFileState {
    pub sha256: String,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub mode: u32,
}

pub type TreeStateMap = BTreeMap<String, TreeFileState>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileSpec {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncTreeReport {
    pub total_files: usize,
    pub stat_cache_hits: usize,
    pub content_hash_hits: usize,
    pub files_written: usize,
    pub permissions_updated: usize,
}

pub fn load_tree_state(src_dir: &Path) -> TreeStateMap {
    let state_path = src_dir.join(TREE_STATE_FILENAME);
    let Ok(bytes) = fs::read(&state_path) else {
        return BTreeMap::new();
    };
    serde_json::from_slice::<TreeStateMap>(&bytes).unwrap_or_default()
}

pub fn save_tree_state(src_dir: &Path, state: &TreeStateMap) -> Result<()> {
    let serialized = serde_json::to_vec(state).context("serializing .xcloom-tree-state.json")?;
    atomic_write_bytes(&src_dir.join(TREE_STATE_FILENAME), &serialized)
}

pub fn is_preserved_workspace_entry(root: &Path, path: &Path, is_dir: bool) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| is_preserved_name(name, is_dir, path.parent() == Some(root)))
}

/// [`is_preserved_workspace_entry`] for an entry `name`; `at_root` when it sits in the root.
fn is_preserved_name(name: &str, is_dir: bool, at_root: bool) -> bool {
    if matches!(
        name,
        ".git" | GEN_STAMP_FILENAME | TREE_STATE_FILENAME | ".x8.yml"
    ) {
        return true;
    }
    if name == "build" && (is_dir || at_root) {
        return true;
    }
    name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace")
}

/// Remove files in `dst_dir` absent from `keep_rel`, while ALWAYS preserving `.xcloom-gen-stamp`,
/// `.xcloom-tree-state.json`, `.x8.yml`, `.git`, `build`, `*.xcodeproj`, and `*.xcworkspace`.
/// The walk goes through directory handles and never follows a link; a `dst_dir` that is a
/// link is left alone.
pub fn prune_stale_files(dst_dir: &Path, keep_rel: &HashSet<String>) {
    if let Ok(root) = open_dir_nofollow(dst_dir) {
        prune_dir(&root, &root, "", keep_rel);
    }
}

fn prune_dir(
    root: &cap_std::fs::Dir,
    dir: &cap_std::fs::Dir,
    prefix: &str,
    keep: &HashSet<String>,
) {
    use cap_fs_ext::DirExt;
    use cap_std::fs::MetadataExt;
    let Ok(entries) = dir.entries() else {
        return;
    };
    // Listed in full first, so the walk holds one descriptor per level.
    let entries: Vec<_> = entries
        .flatten()
        .filter_map(|e| Some((e.file_name(), e.metadata().ok()?)))
        .collect();
    for (os_name, meta) in entries {
        let is_dir = meta.is_dir();
        let name = os_name.to_str();
        if name.is_some_and(|n| is_preserved_name(n, is_dir, prefix.is_empty())) {
            continue;
        }
        let lossy = os_name.to_string_lossy();
        let rel = if prefix.is_empty() {
            lossy.into_owned()
        } else {
            format!("{prefix}/{lossy}")
        };
        if is_dir {
            if let Ok(sub) = dir.open_dir_nofollow(&os_name) {
                prune_dir(root, &sub, &rel, keep);
            }
            // Fails unless the directory is now empty.
            let _ = dir.remove_dir(&os_name);
            continue;
        }
        if keep.contains(&rel) {
            continue;
        }
        // On case-insensitive filesystems (APFS), a case-only rename (`Foo.swift` -> `foo.swift`)
        // shares the same inode: update directory-entry case via temp rename instead of unlinking!
        if let Some(desired_rel) = keep
            .iter()
            .find(|k| k.as_str() != rel && k.eq_ignore_ascii_case(&rel))
        {
            let same = root
                .symlink_metadata(desired_rel)
                .is_ok_and(|d| d.dev() == meta.dev() && d.ino() == meta.ino());
            if same {
                let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let case_tmp = format!(".xcloom-case-tmp-{}-{seq}", std::process::id());
                if dir.rename(&os_name, dir, &case_tmp).is_ok() {
                    let _ = dir.rename(&case_tmp, root, desired_rel);
                }
                continue;
            }
        }
        let _ = dir.remove_file(&os_name);
    }
}

/// Open the regular file `name` in `dir` without following a link (`O_NONBLOCK` keeps a FIFO
/// from blocking the open).
fn open_file_nofollow(
    dir: &cap_std::fs::Dir,
    name: &str,
    write: bool,
) -> std::io::Result<cap_std::fs::File> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
    use cap_std::fs::OpenOptionsExt;
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.read(!write)
        .write(write)
        .follow(FollowSymlinks::No)
        .custom_flags(libc::O_NONBLOCK);
    dir.open_with(name, &opts)
}

/// Write `bytes` to `rel` below the tree's root without following links: every directory on
/// the way is made a real directory (links and files there are unlinked), a non-regular or
/// hard-linked target is removed, and the file is replaced by rename, so nothing outside the
/// root is ever written through. An identical regular file is left alone. `mode` sets the
/// new file's permission bits.
pub(crate) fn write_confined_file(
    tree: &mut ConfinedTree,
    rel: &str,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<()> {
    use cap_std::fs::{MetadataExt, PermissionsExt};
    use std::io::{Read, Write};
    let (parent_rel, name) = split_rel(rel);
    let parent = tree.dir(parent_rel, true)?;
    match parent.symlink_metadata(name) {
        Ok(m) if m.is_file() && m.nlink() == 1 && m.len() == bytes.len() as u64 => {
            let mut existing = Vec::with_capacity(bytes.len());
            let same = open_file_nofollow(parent, name, false)
                .and_then(|mut f| f.read_to_end(&mut existing))
                .is_ok_and(|_| existing == bytes);
            if same {
                return Ok(());
            }
        }
        Ok(m) if m.is_dir() => {
            parent.remove_dir_all(name)?;
            tree.forget();
        }
        _ => {}
    }
    let parent = tree.dir(parent_rel, true)?;
    let tmp = format!(
        ".xcloom-write-tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let _ = parent.remove_file(&tmp);
    let written = (|| -> std::io::Result<()> {
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut f = parent.open_with(&tmp, &opts)?;
        f.write_all(bytes)?;
        if let Some(mode) = mode {
            f.set_permissions(cap_std::fs::Permissions::from_mode(mode))?;
        }
        // Rename replaces a link, a FIFO or a hard link at `name` without writing through it.
        parent.rename(&tmp, parent, name)
    })();
    if let Err(err) = written {
        let _ = parent.remove_file(&tmp);
        return Err(err).with_context(|| format!("writing {rel}"));
    }
    Ok(())
}

/// Sync `specs` into `dst_dir` from `blob_cache_dir`, consulting `.xcloom-tree-state.json` first
/// so unchanged files skip disk reads, skip SHA-256 hashing, and retain their exact `mtime`.
/// Every file is reached through [`ConfinedTree`] handles, so a link a build left on the way
/// is unlinked, never followed.
pub fn sync_tree_from_blob_cache_specs(
    specs: &[ManifestFileSpec],
    blob_cache_dir: &Path,
    dst_dir: &Path,
) -> Result<SyncTreeReport> {
    use cap_std::fs::{MetadataExt, PermissionsExt};
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt as _;
    fs::create_dir_all(dst_dir)?;
    let mut tree = ConfinedTree::open(dst_dir)?;
    // Read without following a link a build may have left in the state file's place.
    let prev_state: TreeStateMap = {
        let mut raw = Vec::new();
        open_file_nofollow(tree.root(), TREE_STATE_FILENAME, false)
            .and_then(|mut f| f.read_to_end(&mut raw))
            .ok()
            .and_then(|_| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    };
    let mut blobs: Option<cap_std::fs::Dir> = None;
    let mut next_state: TreeStateMap = BTreeMap::new();
    let mut keep_rel: HashSet<String> = HashSet::with_capacity(specs.len());
    let mut report = SyncTreeReport::default();
    let file_state = |digest: String, m: &cap_std::fs::Metadata| TreeFileState {
        sha256: digest,
        size: m.len(),
        mtime_sec: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        mode: m.mode() & 0o777,
    };

    for entry in specs {
        let Some(rel) = normalize_manifest_rel(&entry.path) else {
            bail!("unsafe manifest path rejected: {}", entry.path);
        };
        if rel == GEN_STAMP_FILENAME || rel == TREE_STATE_FILENAME {
            continue;
        }
        let digest = entry.sha256.to_ascii_lowercase();
        if digest.len() < 4
            || digest.contains('/')
            || digest.contains('\\')
            || digest.contains("..")
        {
            bail!("invalid manifest sha256 digest for {rel}: {digest}");
        }
        let effective_mode = if (entry.mode & 0o777) == 0 {
            0o644
        } else {
            entry.mode & 0o777
        };

        report.total_files += 1;
        keep_rel.insert(rel.clone());

        let (parent_rel, name) = split_rel(&rel);
        // Links and files in the parent chain are unlinked first, so nothing below follows one.
        let parent = tree.dir(parent_rel, true)?;
        match parent.symlink_metadata(name) {
            Ok(smeta) if smeta.is_dir() => {
                parent.remove_dir_all(name)?;
                tree.forget();
            }
            // A file hard-linked elsewhere is never kept (or chmod-ed): the rename below
            // gives the path a fresh inode.
            Ok(smeta) if smeta.is_file() && smeta.nlink() == 1 => {
                let disk_mode = smeta.mode() & 0o777;
                // 1. Stat-cache fast path: O(1) metadata check, zero file reads, exact mtime kept!
                if let Some(cached) = prev_state.get(&rel)
                    && cached.sha256 == digest
                    && smeta.len() == entry.size
                    && cached.size == smeta.len()
                    && cached.mtime_sec == smeta.mtime()
                    && cached.mtime_nsec == smeta.mtime_nsec()
                    && cached.mode == disk_mode
                    && disk_mode == effective_mode
                {
                    report.stat_cache_hits += 1;
                    next_state.insert(rel, cached.clone());
                    continue;
                }

                // 2. Stale/missing state file fallback: check exact disk bytes SHA-256 and keep mtime if equal!
                if smeta.len() == entry.size {
                    let mut cur_bytes = Vec::new();
                    let opened = open_file_nofollow(parent, name, false).and_then(|mut f| {
                        f.read_to_end(&mut cur_bytes)?;
                        Ok(f)
                    });
                    if let Ok(f) = opened
                        && hex::encode(Sha256::digest(&cur_bytes)) == digest
                    {
                        report.content_hash_hits += 1;
                        if disk_mode != effective_mode {
                            f.set_permissions(cap_std::fs::Permissions::from_mode(effective_mode))?;
                            report.permissions_updated += 1;
                        }
                        let refreshed = f.metadata()?;
                        next_state.insert(rel, file_state(digest, &refreshed));
                        continue;
                    }
                }
            }
            // A link, FIFO or other special file is replaced by the rename below, never
            // opened or written through.
            _ => {}
        }

        // 3. Bytes differ or file absent: materialize atomically from blob cache with fresh mtime.
        let parent = tree.dir(parent_rel, true)?;
        if blobs.is_none() {
            blobs = Some(open_blob_cache(blob_cache_dir)?);
        }
        let Some(blob_dir) = blobs.as_ref() else {
            bail!("blob cache {} is not open", blob_cache_dir.display());
        };
        let blob_rel = format!("{}/{digest}", &digest[..2]);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = format!(".xcloom-sync-tmp-{}-{seq}", std::process::id());
        // `Dir::copy` clones on APFS (`fclonefileat`) and uses `copy_file_range` on Linux.
        // Nothing a build planted under the temporary name is written through.
        let _ = parent.remove_file(&tmp);
        let materialized = (|| -> std::io::Result<()> {
            blob_dir.copy(&blob_rel, parent, &tmp)?;
            parent.set_permissions(&tmp, cap_std::fs::Permissions::from_mode(0o600))?;
            let f = open_file_nofollow(parent, &tmp, true)?.into_std();
            f.set_modified(SystemTime::now())?;
            f.set_permissions(fs::Permissions::from_mode(effective_mode))?;
            drop(f);
            parent.rename(&tmp, parent, name)
        })();
        if let Err(e) = materialized {
            let _ = parent.remove_file(&tmp);
            return Err(e).with_context(|| {
                format!(
                    "materializing blob {blob_rel} at {rel} in {}",
                    dst_dir.display()
                )
            });
        }

        report.files_written += 1;
        let written_meta = parent.symlink_metadata(name)?;
        next_state.insert(rel, file_state(digest, &written_meta));
    }

    prune_stale_files(dst_dir, &keep_rel);
    let state_is_file = tree
        .root()
        .symlink_metadata(TREE_STATE_FILENAME)
        .is_ok_and(|m| m.is_file());
    if next_state != prev_state || !state_is_file {
        let serialized =
            serde_json::to_vec(&next_state).context("serializing .xcloom-tree-state.json")?;
        write_confined_file(&mut tree, TREE_STATE_FILENAME, &serialized, None)?;
    }
    Ok(report)
}

/// Parse a JSON source manifest (`[{path, sha256, size, mode}]`) into file specs.
pub fn manifest_specs_from_json(manifest: &[Value]) -> Vec<ManifestFileSpec> {
    manifest
        .iter()
        .map(|entry| ManifestFileSpec {
            path: entry["path"].as_str().unwrap_or("").to_string(),
            sha256: entry["sha256"].as_str().unwrap_or("").to_string(),
            size: entry["size"].as_u64().unwrap_or(0),
            mode: (entry["mode"].as_u64().unwrap_or(0o644) as u32) & 0o777,
        })
        .collect()
}

/// JSON-manifest counterpart of [`sync_tree_from_blob_cache_specs`].
pub fn sync_tree_from_blob_cache(
    manifest: &[Value],
    blob_cache_dir: &Path,
    dst_dir: &Path,
) -> Result<SyncTreeReport> {
    sync_tree_from_blob_cache_specs(&manifest_specs_from_json(manifest), blob_cache_dir, dst_dir)
}

fn candidate_fallback_filenames(raw_id: &str) -> Vec<String> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed.contains('\0') {
        return Vec::new();
    }
    if Path::new(trimmed).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Vec::new();
    }

    let mut names = Vec::new();
    if !trimmed.contains('/') && !trimmed.contains('\\') {
        names.push(format!("{trimmed}.json"));
    }
    let sanitized: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if !sanitized.is_empty() && sanitized != "." && !sanitized.contains("..") {
        let cand = format!("{sanitized}.json");
        if !names.contains(&cand) {
            names.push(cand);
        }
    }
    names
}

/// Resolve repository configuration from `src_dir` (`.xcloom.json` / `.velox.json`) first; if
/// absent, check `<worker_work_dir>/fallback-configs/<repo_id>.json`,
/// `<worker_work_dir>/fallback-configs/<slot_id>.json`, and
/// `<worker_work_dir>/fallback-configs/default.json`.
///
/// Returns `Ok(Some((config, Some(fallback_path))))` when loaded from `fallback-configs/`,
/// `Ok(Some((config, None)))` when loaded from `src_dir`, or `Ok(None)` if neither exists.
pub fn load_repo_or_fallback_config(
    src_dir: &Path,
    worker_work_dir: &Path,
    repo_id: &str,
    slot_id: &str,
) -> Result<Option<(XCLoomRepoConfig, Option<PathBuf>)>> {
    if let Some(cfg) = XCLoomRepoConfig::load_optional(src_dir)? {
        return Ok(Some((cfg, None)));
    }

    let fb_dir = worker_work_dir.join("fallback-configs");
    if !fb_dir.is_dir() {
        return Ok(None);
    }
    let canon_fb_dir = fs::canonicalize(&fb_dir)
        .with_context(|| format!("canonicalizing fallback-configs dir {}", fb_dir.display()))?;

    let mut ordered_names = Vec::new();
    for n in candidate_fallback_filenames(repo_id) {
        if !ordered_names.contains(&n) {
            ordered_names.push(n);
        }
    }
    for n in candidate_fallback_filenames(slot_id) {
        if !ordered_names.contains(&n) {
            ordered_names.push(n);
        }
    }
    let def_name = "default.json".to_string();
    if !ordered_names.contains(&def_name) {
        ordered_names.push(def_name);
    }

    for fname in ordered_names {
        let cand = fb_dir.join(&fname);
        let Ok(smeta) = fs::symlink_metadata(&cand) else {
            continue;
        };
        if smeta.file_type().is_symlink() {
            let canon_target = fs::canonicalize(&cand).with_context(|| {
                format!("resolving symlinked fallback config {}", cand.display())
            })?;
            if !canon_target.starts_with(&canon_fb_dir) || !canon_target.is_file() {
                bail!(
                    "refusing fallback config symlink '{}' escaping '{}'",
                    cand.display(),
                    canon_fb_dir.display()
                );
            }
        } else if !smeta.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&cand)
            .with_context(|| format!("reading fallback config {}", cand.display()))?;
        let cfg: XCLoomRepoConfig = serde_json::from_str(&raw)
            .with_context(|| format!("parsing fallback config {}", cand.display()))?;
        return Ok(Some((cfg, Some(cand))));
    }
    Ok(None)
}

/// Apply all zero-trust validations (`can_run_repo_shell_hook`, `is_dangerous_build_env_key`,
/// `validate_repo_xcode_setting`) uniformly across any loaded `XCLoomRepoConfig` (whether from
/// `.xcloom.json` or `<work_dir>/fallback-configs/*.json`).
#[allow(clippy::too_many_arguments)]
pub fn validate_repo_config_zero_trust(
    cfg: &XCLoomRepoConfig,
    mode: &str,
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    slot_id: &str,
) -> Result<()> {
    validate_repo_config_zero_trust_in_dirs(
        cfg,
        mode,
        has_asc_signing,
        role,
        trusted_slots,
        allow_generator_on_signer,
        slot_id,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn validate_repo_config_zero_trust_in_dirs(
    cfg: &XCLoomRepoConfig,
    mode: &str,
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    slot_id: &str,
    candidate_dirs: &[PathBuf],
) -> Result<()> {
    let is_trusted_slot = !trusted_slots.is_empty() && trusted_slots.iter().any(|s| s == slot_id);
    if !cfg.build_env.is_empty() {
        can_run_repo_shell_hook(
            has_asc_signing,
            role,
            trusted_slots,
            allow_generator_on_signer,
            slot_id,
            "build_env",
        )?;
        for k in cfg.build_env.keys() {
            if is_dangerous_build_env_key(k) && !is_trusted_slot && !allow_generator_on_signer {
                bail!("refusing dangerous build_env override '{k}' from untrusted repository");
            }
        }
    }
    if !cfg.pre_generate_signing_mac.trim().is_empty()
        && (mode == "archive" || mode == "testflight")
    {
        can_run_repo_shell_hook(
            has_asc_signing,
            role,
            trusted_slots,
            allow_generator_on_signer,
            slot_id,
            "pre_generate_signing_mac",
        )?;
    }
    if !cfg.project_generator.trim().is_empty() {
        can_run_repo_shell_hook(
            has_asc_signing,
            role,
            trusted_slots,
            allow_generator_on_signer,
            slot_id,
            "project_generator",
        )?;
    }
    if !cfg.build_queue_script.trim().is_empty() {
        can_run_repo_shell_hook(
            has_asc_signing,
            role,
            trusted_slots,
            allow_generator_on_signer,
            slot_id,
            "build_queue_script",
        )?;
    }
    for (k, v) in &cfg.build_settings {
        validate_repo_xcode_setting_in_dirs(
            has_asc_signing,
            role,
            trusted_slots,
            allow_generator_on_signer,
            slot_id,
            "build_settings",
            k,
            v,
            candidate_dirs,
        )?;
    }
    if mode == "build" {
        for (k, v) in &cfg.build_only_settings {
            validate_repo_xcode_setting_in_dirs(
                has_asc_signing,
                role,
                trusted_slots,
                allow_generator_on_signer,
                slot_id,
                "build_only_settings",
                k,
                v,
                candidate_dirs,
            )?;
        }
    } else {
        for (k, v) in &cfg.version_placeholders {
            validate_repo_xcode_setting_in_dirs(
                has_asc_signing,
                role,
                trusted_slots,
                allow_generator_on_signer,
                slot_id,
                "version_placeholders",
                k,
                v,
                candidate_dirs,
            )?;
        }
    }
    Ok(())
}

/// Resolve deterministic `KEY=VALUE` Xcode build settings for `execute_job`, defaulting
/// `CURRENT_PROJECT_VERSION` to `"1"` on `mode == "build"` (and always `"1"` when `cfg` is `None`)
/// so branch switches and monotonic timestamps never bust Swift/Clang CAS keys.
///
/// Swift optimization / compilation-mode settings are only emitted when explicitly requested
/// (`.xcloom.json` `optimization_level` / `compilation_mode`, or a non-empty
/// `XCLOOM_COMPILATION_MODE` override passed as `comp_mode_override`). By default the project's
/// own per-target build settings apply, so a TestFlight binary matches an Xcode Archive.
#[allow(clippy::too_many_arguments)]
pub fn resolve_xcode_extra_settings_for_job(
    cfg: Option<&XCLoomRepoConfig>,
    mode: &str,
    build_num: &str,
    team_id: &str,
    comp_mode_override: Option<&str>,
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    slot_id: &str,
) -> Result<Vec<String>> {
    let clean_comp_override = comp_mode_override.map(str::trim).filter(|s| !s.is_empty());
    if let Some(cfg) = cfg {
        let comp_mode = clean_comp_override
            .or_else(|| Some(cfg.compilation_mode.trim()).filter(|s| !s.is_empty()));
        let opt_lvl = Some(cfg.optimization_level.trim()).filter(|s| !s.is_empty());
        let default_proj_ver = if mode == "build" { "1" } else { build_num };

        let mut smap: BTreeMap<String, String> = BTreeMap::new();
        if let Some(lvl) = opt_lvl {
            smap.insert("SWIFT_OPTIMIZATION_LEVEL".into(), lvl.into());
        }
        if let Some(cm) = comp_mode {
            smap.insert("SWIFT_COMPILATION_MODE".into(), cm.into());
        }
        smap.insert("CURRENT_PROJECT_VERSION".into(), default_proj_ver.into());
        if !team_id.is_empty() {
            smap.insert("DEVELOPMENT_TEAM".into(), team_id.into());
            smap.insert("CODE_SIGN_STYLE".into(), "Automatic".into());
        }
        let mut add_settings = |section: &str, entries: &BTreeMap<String, String>| -> Result<()> {
            for (k, v) in entries {
                validate_repo_xcode_setting(
                    has_asc_signing,
                    role,
                    trusted_slots,
                    allow_generator_on_signer,
                    slot_id,
                    section,
                    k,
                    v,
                )?;
                smap.insert(k.clone(), v.clone());
            }
            Ok(())
        };
        add_settings("build_settings", &cfg.build_settings)?;
        if mode == "build" {
            add_settings("build_only_settings", &cfg.build_only_settings)?;
        } else {
            add_settings("version_placeholders", &cfg.version_placeholders)?;
        }
        Ok(smap.into_iter().map(|(k, v)| format!("{k}={v}")).collect())
    } else {
        let const_ver = "1";
        let mut extra_settings = Vec::new();
        if let Some(cm) = clean_comp_override {
            extra_settings.push(format!("SWIFT_COMPILATION_MODE={cm}"));
        }
        extra_settings.push(format!("CURRENT_PROJECT_VERSION={const_ver}"));
        if !team_id.is_empty() {
            extra_settings.push(format!("DEVELOPMENT_TEAM={team_id}"));
            extra_settings.push("CODE_SIGN_STYLE=Automatic".into());
        }
        Ok(extra_settings)
    }
}

#[cfg(test)]
#[path = "gen_cache_tests.rs"]
mod tests;
