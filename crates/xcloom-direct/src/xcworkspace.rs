//! Pure-Rust `.xcworkspace` (`contents.xcworkspacedata`) XML parser with strict workspace-root
//! path and symlink confinement.

use crate::pbxproj_build::ensure_path_confined_to_source_root;
use crate::spm_macros::{dir_has_any_spm_manifest, is_spm_manifest_filename};
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::fs_safe::read_bounded_regular_bytes;

/// Hard upper bound (4 MiB) on `contents.xcworkspacedata` size read from disk.
pub const MAX_XCWORKSPACE_DATA_BYTES: u64 = 4 * 1024 * 1024;

fn is_xcworkspacedata_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("contents.xcworkspacedata"))
}

/// Parsed Xcode workspace (`<Name>.xcworkspace/contents.xcworkspacedata`) with member `.xcodeproj`
/// containers and local SwiftPM package directories in XML declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedXcWorkspace {
    pub workspace_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub projects: Vec<PathBuf>,
    pub spm_packages: Vec<PathBuf>,
    pub all_file_refs: Vec<PathBuf>,
}

impl ParsedXcWorkspace {
    pub(crate) fn package_scheme_files<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = PathBuf> + 'a {
        self.spm_packages.iter().filter_map(move |pkg| {
            crate::xcscheme::xcodeproj_scheme_file(&pkg.join(".swiftpm/xcode"), name)
        })
    }
}

fn resolve_workspace_dir_and_default_root(workspace_or_data: &Path) -> Result<(PathBuf, PathBuf)> {
    let ws_dir = if is_xcworkspacedata_filename(workspace_or_data) {
        workspace_or_data
            .parent()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "contents.xcworkspacedata has no parent .xcworkspace directory: {}",
                    workspace_or_data.display()
                )
            })?
            .to_path_buf()
    } else {
        workspace_or_data.to_path_buf()
    };

    // Embedded `<App>.xcodeproj/project.xcworkspace` resolves `container:` and `self:` relative
    // to `<App>.xcodeproj`'s parent directory.
    if ws_dir.file_name().and_then(|s| s.to_str()) == Some("project.xcworkspace")
        && let Some(xcodeproj_dir) = ws_dir.parent()
        && xcodeproj_dir.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
    {
        let root = xcodeproj_dir
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        return Ok((ws_dir, root));
    }

    let root = ws_dir
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Ok((ws_dir, root))
}

/// Parse `<Name>.xcworkspace` (or `<Name>.xcworkspace/contents.xcworkspacedata`), confining all
/// `<Group>` and `<FileRef>` locations inside the workspace's root directory.
pub fn parse_xcworkspace(workspace_or_data: &Path) -> Result<ParsedXcWorkspace> {
    let (_, default_root) = resolve_workspace_dir_and_default_root(workspace_or_data)?;
    parse_xcworkspace_confined(workspace_or_data, &default_root)
}

/// Parse `<Name>.xcworkspace` (or `contents.xcworkspacedata`), strictly confining the workspace
/// and every referenced `.xcodeproj` or SwiftPM package inside `confine_root`.
pub fn parse_xcworkspace_confined(
    workspace_or_data: &Path,
    confine_root: &Path,
) -> Result<ParsedXcWorkspace> {
    let (ws_dir, _) = resolve_workspace_dir_and_default_root(workspace_or_data)?;
    ensure_path_confined_to_source_root(&ws_dir, confine_root, ".xcworkspace container")?;
    verify_existing_ancestors_confined(&ws_dir, confine_root, ".xcworkspace container")?;

    let data_path = if is_xcworkspacedata_filename(workspace_or_data) {
        workspace_or_data.to_path_buf()
    } else {
        ws_dir.join("contents.xcworkspacedata")
    };
    ensure_path_confined_to_source_root(&data_path, confine_root, "contents.xcworkspacedata")?;
    let raw_bytes =
        read_bounded_regular_bytes(&data_path, MAX_XCWORKSPACE_DATA_BYTES, Some(confine_root))
            .map_err(|err| {
                err.into_anyhow(
                    "contents.xcworkspacedata",
                    &data_path,
                    Some(confine_root),
                    None,
                )
            })?;
    let raw = String::from_utf8(raw_bytes).with_context(|| {
        format!(
            "non-UTF8 contents.xcworkspacedata '{}'",
            data_path.display()
        )
    })?;
    parse_xcworkspacedata_xml(&raw, &ws_dir, confine_root)
}

/// Parse raw `contents.xcworkspacedata` XML for `workspace_dir`, confining all resolved `<Group>`
/// and `<FileRef>` locations inside `confine_root`.
pub fn parse_xcworkspacedata_xml(
    raw_xml: &str,
    workspace_dir: &Path,
    confine_root: &Path,
) -> Result<ParsedXcWorkspace> {
    ensure_path_confined_to_source_root(workspace_dir, confine_root, ".xcworkspace directory")?;
    let enclosing_xcodeproj =
        if workspace_dir.file_name().and_then(|s| s.to_str()) == Some("project.xcworkspace") {
            workspace_dir
                .parent()
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("xcodeproj"))
                .map(Path::to_path_buf)
        } else {
            None
        };
    let container_dir = match &enclosing_xcodeproj {
        Some(xp) => xp.parent().unwrap_or(confine_root).to_path_buf(),
        None => workspace_dir.parent().unwrap_or(confine_root).to_path_buf(),
    };
    ensure_path_confined_to_source_root(
        &container_dir,
        confine_root,
        "xcworkspace container root",
    )?;

    let mut reader = quick_xml::Reader::from_str(raw_xml);
    reader.config_mut().check_end_names = false;
    reader.config_mut().check_comments = false;

    let mut group_stack: Vec<PathBuf> = vec![container_dir.clone()];
    let mut projects: Vec<PathBuf> = Vec::new();
    let mut spm_packages: Vec<PathBuf> = Vec::new();
    let mut all_file_refs: Vec<PathBuf> = Vec::new();

    let extract_location = |e: &quick_xml::events::BytesStart<'_>| -> Option<String> {
        e.attributes().with_checks(false).flatten().find_map(|a| {
            let k: &str = a.key.as_ref();
            if k.eq_ignore_ascii_case("location") {
                Some(
                    a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map(|c| c.trim().to_string())
                        .unwrap_or_else(|_| a.value.trim().to_string()),
                )
            } else {
                None
            }
        })
    };

    loop {
        let (tag_name, loc_opt, self_closing) = match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => {
                let name = e.name().as_ref().to_string();
                let loc = extract_location(&e);
                (name, loc, false)
            }
            Ok(quick_xml::events::Event::Empty(e)) => {
                let name = e.name().as_ref().to_string();
                let loc = extract_location(&e);
                (name, loc, true)
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let close_qname = e.name();
                let close_name: &str = close_qname.as_ref();
                if close_name.eq_ignore_ascii_case("Group") && group_stack.len() > 1 {
                    group_stack.pop();
                }
                continue;
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => continue,
            Err(_) => break,
        };

        if tag_name.eq_ignore_ascii_case("Group") {
            let cur_group_dir = group_stack.last().expect("non-empty group_stack").clone();
            let resolved_group = match loc_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(loc) => resolve_workspace_location(
                    loc,
                    &cur_group_dir,
                    &container_dir,
                    enclosing_xcodeproj.as_deref(),
                    confine_root,
                    "xcworkspace <Group>",
                )
                .map_err(WorkspaceLocationError::into_anyhow)?,
                None => cur_group_dir,
            };
            if !self_closing {
                group_stack.push(resolved_group);
            }
        } else if tag_name.eq_ignore_ascii_case("FileRef") {
            let Some(loc) = loc_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let cur_group_dir = group_stack.last().expect("non-empty group_stack");
            let resolved = match resolve_workspace_location(
                loc,
                cur_group_dir,
                &container_dir,
                enclosing_xcodeproj.as_deref(),
                confine_root,
                "xcworkspace <FileRef>",
            ) {
                Ok(p) => p,
                Err(WorkspaceLocationError::UnconfinedLexical(_))
                    if is_ignorable_non_container_file_ref_location(loc) =>
                {
                    // Real `xcodebuild` ignores stale unconfined IDE-navigator `<FileRef>` entries
                    // (e.g. developer-machine absolute paths to `.xctestplan`, `.md`, or `.plist`
                    // files) while strictly confining `.xcodeproj`, `.xcworkspace`, SwiftPM
                    // package references (including dotted package dirs like `../GRDB.swift`),
                    // and any symlink-escaping in-root entry. Never probe or record unconfined paths.
                    continue;
                }
                Err(err) => return Err(err.into_anyhow()),
            };
            if !all_file_refs.contains(&resolved) {
                all_file_refs.push(resolved.clone());
            }
            let ext = resolved.extension().and_then(|s| s.to_str()).unwrap_or("");
            let fname = resolved.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("xcodeproj") {
                if !projects.contains(&resolved) {
                    projects.push(resolved);
                }
            } else if is_spm_manifest_filename(fname) {
                if let Some(pkg_dir) = resolved.parent() {
                    let pkg_pb = pkg_dir.to_path_buf();
                    ensure_path_confined_to_source_root(
                        &pkg_pb,
                        confine_root,
                        "xcworkspace SwiftPM package",
                    )?;
                    if !spm_packages.contains(&pkg_pb) {
                        spm_packages.push(pkg_pb);
                    }
                }
            } else if resolved.is_dir()
                && dir_has_any_spm_manifest(&resolved)
                && !spm_packages.contains(&resolved)
            {
                spm_packages.push(resolved);
            }
        }
    }

    Ok(ParsedXcWorkspace {
        workspace_dir: workspace_dir.to_path_buf(),
        workspace_root: confine_root.to_path_buf(),
        projects,
        spm_packages,
        all_file_refs,
    })
}

enum WorkspaceLocationError {
    /// Lexical path outside `confine_root` (stale developer absolute path or `..` climbing above
    /// `confine_root`). Only eligible for non-container `<FileRef>` skipping.
    UnconfinedLexical(anyhow::Error),
    /// Hard confinement or syntax failure (NUL byte, backslash, unknown scheme, or an in-root
    /// path resolving via symlink outside `confine_root`). Must never be swallowed.
    Hard(anyhow::Error),
}

impl WorkspaceLocationError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::UnconfinedLexical(e) | Self::Hard(e) => e,
        }
    }
}

/// Whether an unconfined lexical `<FileRef location="...">` unambiguously names a non-build-
/// container IDE-navigator document or config file (such as `.xctestplan`, `.md`, `.txt`,
/// `.xcconfig`, `.json`, `.plist`) rather than an `.xcodeproj`, `.xcworkspace`, SwiftPM manifest
/// (`Package.swift`), or SwiftPM package directory (including dotted repo names like `GRDB.swift`
/// or `R.swift`). Always returns `false` on NUL bytes, backslashes, trailing separators, missing
/// extensions, unknown schemes, `.swift`, and build-container extensions.
fn is_ignorable_non_container_file_ref_location(raw_loc: &str) -> bool {
    if raw_loc.contains('\0') || raw_loc.contains('\\') {
        return false;
    }
    let (scheme, raw_rel) = match raw_loc.split_once(':') {
        Some((s, r)) => (s.trim(), r.trim()),
        None => ("group", raw_loc.trim()),
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "group" | "container" | "self" | "absolute"
    ) {
        return false;
    }
    if raw_rel.is_empty() || raw_rel.ends_with('/') {
        return false;
    }
    let leaf = raw_rel.rsplit('/').next().unwrap_or(raw_rel);
    if leaf.is_empty() || leaf == "." || leaf == ".." || is_spm_manifest_filename(leaf) {
        return false;
    }
    let Some(ext) = Path::new(leaf).extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "xctestplan"
            | "xcscheme"
            | "md"
            | "markdown"
            | "txt"
            | "rtf"
            | "xcconfig"
            | "json"
            | "plist"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "strings"
            | "xcstrings"
            | "entitlements"
            | "storyboard"
            | "xib"
            | "pdf"
            | "png"
            | "jpg"
            | "jpeg"
            | "svg"
            | "lock"
            | "podspec"
            | "resolved"
            | "gitignore"
            | "cfg"
            | "ini"
            | "csv"
            | "log"
    )
}

fn resolve_workspace_location(
    raw_loc: &str,
    current_group_dir: &Path,
    container_dir: &Path,
    enclosing_xcodeproj: Option<&Path>,
    confine_root: &Path,
    label: &str,
) -> std::result::Result<PathBuf, WorkspaceLocationError> {
    if raw_loc.contains('\0') {
        return Err(WorkspaceLocationError::Hard(anyhow::anyhow!(
            "{label} contains NUL byte in location"
        )));
    }
    let (scheme, raw_rel) = match raw_loc.split_once(':') {
        Some((s, r)) => (s.trim(), r.trim()),
        None => ("group", raw_loc.trim()),
    };
    if raw_rel.contains('\\') {
        return Err(WorkspaceLocationError::Hard(anyhow::anyhow!(
            "{label} location '{raw_loc}' contains disallowed backslash separator"
        )));
    }

    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc == "absolute" {
        if raw_rel.starts_with('/') || Path::new(raw_rel).is_absolute() {
            return Err(WorkspaceLocationError::UnconfinedLexical(anyhow::anyhow!(
                "{label} location '{raw_loc}' uses an absolute path outside confined workspace root '{}'",
                confine_root.display()
            )));
        }
        return Err(WorkspaceLocationError::Hard(anyhow::anyhow!(
            "{label} unsupported or malformed absolute location '{raw_loc}'"
        )));
    }
    if !matches!(scheme_lc.as_str(), "group" | "container" | "self") {
        return Err(WorkspaceLocationError::Hard(anyhow::anyhow!(
            "{label} unsupported or unconfined location scheme '{scheme_lc}:' in '{raw_loc}' (only group:, container:, and self: within '{}' are permitted)",
            confine_root.display()
        )));
    }

    if raw_rel.starts_with('/') || Path::new(raw_rel).is_absolute() {
        return Err(WorkspaceLocationError::UnconfinedLexical(anyhow::anyhow!(
            "{label} location '{raw_loc}' uses an absolute path outside confined workspace root '{}'",
            confine_root.display()
        )));
    }

    let candidate = match scheme_lc.as_str() {
        "group" => join_confined_lexical(current_group_dir, raw_rel, confine_root, label)?,
        "container" => join_confined_lexical(container_dir, raw_rel, confine_root, label)?,
        "self" => {
            if raw_rel.is_empty() {
                match enclosing_xcodeproj {
                    Some(xp) => xp.to_path_buf(),
                    None => container_dir.to_path_buf(),
                }
            } else if let Some(xp) = enclosing_xcodeproj {
                if xp.file_name().and_then(|s| s.to_str()) == Some(raw_rel) {
                    xp.to_path_buf()
                } else {
                    join_confined_lexical(container_dir, raw_rel, confine_root, label)?
                }
            } else {
                join_confined_lexical(container_dir, raw_rel, confine_root, label)?
            }
        }
        _ => unreachable!(),
    };

    ensure_path_confined_to_source_root(&candidate, confine_root, label)
        .map_err(WorkspaceLocationError::Hard)?;
    verify_existing_ancestors_confined(&candidate, confine_root, label)
        .map_err(WorkspaceLocationError::Hard)?;
    Ok(candidate)
}

fn normalize_lexical<'a>(path: &'a Path, label: &str) -> Result<Vec<Component<'a>>> {
    let mut stack = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    bail!("{label} escapes root via '..': {}", path.display());
                }
            }
            other => stack.push(other),
        }
    }
    Ok(stack)
}

fn join_confined_lexical(
    base_dir: &Path,
    rel_subpath: &str,
    confine_root: &Path,
    label: &str,
) -> std::result::Result<PathBuf, WorkspaceLocationError> {
    let root_comps =
        normalize_lexical(confine_root, label).map_err(WorkspaceLocationError::Hard)?;
    let mut stack = normalize_lexical(base_dir, label).map_err(WorkspaceLocationError::Hard)?;
    if stack.len() < root_comps.len() || stack[..root_comps.len()] != root_comps[..] {
        return Err(WorkspaceLocationError::Hard(anyhow::anyhow!(
            "{label} base '{}' is outside workspace root '{}'",
            base_dir.display(),
            confine_root.display()
        )));
    }

    for seg in rel_subpath.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg.contains('\\') {
            return Err(WorkspaceLocationError::Hard(anyhow::anyhow!(
                "{label} location '{rel_subpath}' contains disallowed backslash separator"
            )));
        }
        if seg == ".." {
            if stack.len() <= root_comps.len() {
                return Err(WorkspaceLocationError::UnconfinedLexical(anyhow::anyhow!(
                    "{label} location '{rel_subpath}' escapes workspace root '{}' via '..'",
                    confine_root.display()
                )));
            }
            stack.pop();
        } else {
            stack.push(Component::Normal(std::ffi::OsStr::new(seg)));
        }
    }

    let mut out = PathBuf::new();
    for comp in stack {
        out.push(comp.as_os_str());
    }
    Ok(out)
}

fn verify_existing_ancestors_confined(
    target: &Path,
    confine_root: &Path,
    label: &str,
) -> Result<()> {
    let Ok(canon_root) = fs::canonicalize(confine_root) else {
        return Ok(());
    };
    let Ok(rel) = target.strip_prefix(confine_root) else {
        return Ok(());
    };
    let mut cur = confine_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if cur.symlink_metadata().is_ok() {
            let canon = fs::canonicalize(&cur).with_context(|| {
                format!(
                    "resolving {label} path '{}' within workspace root '{}'",
                    cur.display(),
                    confine_root.display()
                )
            })?;
            if !canon.starts_with(&canon_root) {
                bail!(
                    "{label} '{}' resolves via symlink outside workspace root '{}' (resolved: '{}')",
                    target.display(),
                    canon_root.display(),
                    canon.display()
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
