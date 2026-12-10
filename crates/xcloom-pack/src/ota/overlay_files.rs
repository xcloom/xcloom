//! `.xcloom.json` `preview.overlay_files`: configuration files a side-by-side `.dev` bundle gets in
//! place of the app's own, such as a `GoogleService-Info.plist` registered for the `.dev` bundle
//! ID. Each entry maps a path inside the `.app` (`GoogleService-Info.plist`,
//! `PlugIns/Share.appex/GoogleService-Info.plist`) to a file in the repository.
//!
//! Replacing a `GoogleService-Info.plist` whose `REVERSED_CLIENT_ID` changes also replaces the
//! matching `com.googleusercontent.apps.*` URL scheme in the containing bundle's `Info.plist`, so
//! Google Sign-In calls back into the `.dev` app.
//!
//! Names are compared without regard to ASCII/Unicode letter case, duplicate destinations after
//! path normalization and lowercasing are refused, and each destination is resolved on disk via
//! `canonicalize` to catch filesystem aliases such as APFS Unicode case folding and NFC/NFD
//! normalization (`info.plist`, `Info.pli\u{17f}t`, and `_codesignature/CodeResources` resolve
//! to the protected files on disk).

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

/// File name whose `REVERSED_CLIENT_ID` is kept in step with the bundle's URL schemes.
pub const GOOGLE_SERVICE_INFO_PLIST: &str = "GoogleService-Info.plist";
const GOOGLE_SCHEME_PREFIX: &str = "com.googleusercontent.apps.";

/// Most entries `preview.overlay_files` may list.
pub const MAX_OVERLAY_FILES: usize = 64;
/// Largest overlay source file: 16 MiB.
pub const MAX_OVERLAY_SOURCE_BYTES: u64 = 16 * 1024 * 1024;

/// One replacement: `dest` relative to the `.app` root, `source` an absolute path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayFile {
    pub dest: String,
    pub source: PathBuf,
}

/// What planned overlay file replacements changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayReport {
    /// `dest` of every replaced file, in order.
    pub replaced: Vec<String>,
    /// `<Info.plist>: <old scheme> -> <new scheme>` for every synced Google Sign-In scheme.
    pub url_scheme_syncs: Vec<String>,
}

fn name_is(name: &std::ffi::OsStr, want: &str) -> bool {
    name.to_str().is_some_and(|s| s.eq_ignore_ascii_case(want))
}

/// Names a bundle needs intact to install and launch; an overlay never replaces them.
fn protected_dest(rel: &Path) -> Option<&'static str> {
    let name = rel.file_name().unwrap_or_default();
    if name_is(name, "Info.plist") {
        return Some("an Info.plist");
    }
    if name_is(name, "embedded.mobileprovision") || name_is(name, "embedded.provisionprofile") {
        return Some("a provisioning profile");
    }
    if rel
        .components()
        .any(|c| name_is(c.as_os_str(), "_CodeSignature"))
    {
        return Some("a code signature");
    }
    None
}

fn check_count(n: usize) -> Result<()> {
    if n > MAX_OVERLAY_FILES {
        bail!("preview.overlay_files lists {n} files; at most {MAX_OVERLAY_FILES} are allowed");
    }
    Ok(())
}

/// Open an overlay source for reading: a regular file (never followed through a symlink) of at
/// most [`MAX_OVERLAY_SOURCE_BYTES`]. `label` names it in errors.
fn open_source(path: &Path, label: &str) -> Result<File> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("preview.overlay_files source {label} is missing"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "preview.overlay_files source {label} must be a regular file, not a symlink or directory"
        );
    }
    // `O_NONBLOCK`: a path swapped for a FIFO after the check above must not block the open.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening preview.overlay_files source {label}"))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("preview.overlay_files source {label} must be a regular file");
    }
    if meta.len() > MAX_OVERLAY_SOURCE_BYTES {
        bail!(
            "preview.overlay_files source {label} is {} bytes; an overlay file is at most 16 MiB",
            meta.len()
        );
    }
    Ok(file)
}

fn reject_macho_source(head: &[u8], label: &str) -> Result<()> {
    if xcloom_core::macho::is_macho_magic(head) {
        bail!(
            "preview.overlay_files source {label} is a Mach-O binary; overlays carry configuration files only"
        );
    }
    Ok(())
}

/// The whole source, read through [`open_source`] and never more than the size cap.
fn read_source(path: &Path, label: &str) -> Result<Vec<u8>> {
    let file = open_source(path, label)?;
    let cap = (file
        .metadata()
        .map(|m| m.len().min(MAX_OVERLAY_SOURCE_BYTES))
        .unwrap_or(0) as usize)
        .saturating_add(1);
    let mut bytes = Vec::with_capacity(cap);
    file.take(MAX_OVERLAY_SOURCE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading preview.overlay_files source {label}"))?;
    if bytes.len() as u64 > MAX_OVERLAY_SOURCE_BYTES {
        bail!("preview.overlay_files source {label} grew past 16 MiB while it was read");
    }
    reject_macho_source(&bytes, label)?;
    Ok(bytes)
}

/// The first four bytes, enough for a Mach-O magic check.
fn head4(r: impl Read) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(4);
    r.take(4).read_to_end(&mut head)?;
    Ok(head)
}

fn validate_dest(dest: &str) -> Result<PathBuf> {
    let trimmed = dest.trim();
    let rel = PathBuf::from(trimmed);
    let plain = !trimmed.is_empty() && rel.components().all(|c| matches!(c, Component::Normal(_)));
    if !plain {
        bail!(
            "preview.overlay_files destination '{dest}' must be a path inside the .app without '..' or a leading '/'"
        );
    }
    if let Some(what) = protected_dest(&rel) {
        bail!("preview.overlay_files destination '{dest}' would replace {what}");
    }
    // `PlugIns//Share.appex/x` and `PlugIns/Share.appex/x/` name one file: keep one spelling.
    Ok(rel.components().collect())
}

/// Normalized ASCII and Unicode lowercase key for a destination path; on-disk path resolution
/// catches other filesystem aliases such as APFS Unicode case folding and NFC/NFD normalization.
fn dest_fold_key(rel: &Path) -> String {
    rel.components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .to_lowercase()
}

/// Validate every destination string and reject duplicates after path normalization and
/// ASCII/Unicode lowercasing. Returns the normalized relative paths in input order.
fn validate_unique_dests<'a, I>(dests: I) -> Result<Vec<PathBuf>>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: BTreeMap<String, &'a str> = BTreeMap::new();
    let mut normalized = Vec::new();
    for dest in dests {
        let rel = validate_dest(dest)?;
        let key = dest_fold_key(&rel);
        if let Some(prev) = seen.insert(key, dest) {
            bail!(
                "preview.overlay_files destination '{dest}' duplicates '{prev}' (normalized as '{}'; destinations are matched case-insensitively)",
                rel.display()
            );
        }
        normalized.push(rel);
    }
    Ok(normalized)
}

/// Resolve `.xcloom.json` `preview.overlay_files` (destination -> source relative to `repo_root`)
/// into checked absolute sources. At most [`MAX_OVERLAY_FILES`] entries; duplicate destinations
/// after path normalization and ASCII/Unicode lowercasing are refused; a source must be a regular
/// file inside the repository, at most [`MAX_OVERLAY_SOURCE_BYTES`], and not Mach-O.
pub fn resolve_overlay_files(
    map: &BTreeMap<String, String>,
    repo_root: &Path,
) -> Result<Vec<OverlayFile>> {
    if map.is_empty() {
        return Ok(Vec::new());
    }
    check_count(map.len())?;
    let rels = validate_unique_dests(map.keys().map(String::as_str))?;
    let root = fs::canonicalize(repo_root)
        .with_context(|| format!("resolving repository {}", repo_root.display()))?;
    let mut out = Vec::with_capacity(map.len());
    for ((dest, source), rel) in map.iter().zip(rels) {
        let label = format!("'{source}' for '{dest}'");
        // The repository-relative path may not be a symlink itself; one inside it may still
        // pass through a symlinked directory, which `canonicalize` resolves and confines below.
        let src = root.join(source.trim());
        let meta = fs::symlink_metadata(&src)
            .with_context(|| format!("preview.overlay_files source {label} is missing"))?;
        if !meta.is_file() {
            bail!("preview.overlay_files source {label} must be a regular file, not a symlink or directory");
        }
        let canon = fs::canonicalize(&src)?;
        if !canon.starts_with(&root) {
            bail!("preview.overlay_files source '{source}' is outside the repository");
        }
        let head = head4(open_source(&canon, &label)?)
            .with_context(|| format!("reading preview.overlay_files source {label}"))?;
        reject_macho_source(&head, &label)?;
        out.push(OverlayFile {
            dest: rel.to_string_lossy().into_owned(),
            source: canon,
        });
    }
    Ok(out)
}

/// `REVERSED_CLIENT_ID` of a `GoogleService-Info.plist`, if it has one.
pub fn reversed_client_id(google_plist: &Dictionary) -> Option<String> {
    google_plist
        .get("REVERSED_CLIENT_ID")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Replace the Google Sign-In URL scheme `old` (or, when `old` is unknown or absent, the only
/// `com.googleusercontent.apps.*` scheme) with `new` in `info`'s `CFBundleURLTypes`. Returns the
/// replaced schemes. A bundle that registers no Google scheme is left alone.
pub fn sync_google_url_scheme(info: &mut Dictionary, old: Option<&str>, new: &str) -> Vec<String> {
    let Some(Value::Array(types)) = info.get_mut("CFBundleURLTypes") else {
        return Vec::new();
    };
    let mut schemes: Vec<&mut String> = types
        .iter_mut()
        .filter_map(Value::as_dictionary_mut)
        .filter_map(|d| match d.get_mut("CFBundleURLSchemes") {
            Some(Value::Array(a)) => Some(a),
            _ => None,
        })
        .flatten()
        .filter_map(|v| match v {
            Value::String(s) => Some(s),
            _ => None,
        })
        .collect();
    let exact: Vec<usize> = schemes
        .iter()
        .enumerate()
        .filter(|(_, s)| old.is_some_and(|o| s.eq_ignore_ascii_case(o)))
        .map(|(i, _)| i)
        .collect();
    let targets = if !exact.is_empty() {
        exact
    } else {
        let google: Vec<usize> = schemes
            .iter()
            .enumerate()
            .filter(|(_, s)| s.to_ascii_lowercase().starts_with(GOOGLE_SCHEME_PREFIX))
            .map(|(i, _)| i)
            .collect();
        // Several Google schemes and none equal to the old client ID: which one belongs to this
        // plist is unknown, so none is touched.
        if google.len() == 1 {
            google
        } else {
            Vec::new()
        }
    };
    let mut replaced = Vec::new();
    for i in targets {
        if schemes[i].as_str() != new {
            replaced.push(std::mem::replace(schemes[i], new.to_string()));
        }
    }
    replaced
}

/// Whether `path`'s file name is `GoogleService-Info.plist` (ignoring ASCII case).
pub(crate) fn is_google_service_plist(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| name_is(n, GOOGLE_SERVICE_INFO_PLIST))
}

/// The `.app` or `.appex` directory under `app` that contains `rel`, as a path relative to `app`
/// (empty for the root bundle).
pub(crate) fn containing_bundle(rel: &Path) -> PathBuf {
    let mut bundle = PathBuf::new();
    let mut cur = PathBuf::new();
    if let Some(parent) = rel.parent() {
        for c in parent.components() {
            cur.push(c);
            let ext = Path::new(c.as_os_str()).extension().unwrap_or_default();
            if name_is(ext, "app") || name_is(ext, "appex") {
                bundle = cur.clone();
            }
        }
    }
    bundle
}

fn parse_google_service_plist(bytes: &[u8], source: &Path) -> Result<Dictionary> {
    Value::from_reader(std::io::Cursor::new(bytes))
        .ok()
        .and_then(Value::into_dictionary)
        .with_context(|| format!("parsing {} as a property list", source.display()))
}

/// Read and parse an overlay source for a `GoogleService-Info.plist` using the same regular-file,
/// size-cap, non-Mach-O, and property-list checks as [`prepare_overlay_plan_entries`].
pub(crate) fn read_google_service_overlay_plist(source: &Path, dest: &str) -> Result<Dictionary> {
    let bytes = read_source(source, &format!("'{}' for '{}'", source.display(), dest))?;
    parse_google_service_plist(&bytes, source)
}

enum ConfinedFile {
    Found { abs: PathBuf, on_disk: PathBuf },
    NotFound,
}

/// Resolve `rel` (a normalized relative path whose components are all `Component::Normal`) to an
/// existing regular file under `app_canon` without traversing any symlink. Returns
/// [`ConfinedFile::Found`] with both its canonical absolute path and its path relative to
/// `app_canon` as stored on disk, or [`ConfinedFile::NotFound`] when a path component does not
/// exist inside `app_canon`.
fn lookup_confined_file(app_canon: &Path, rel: &Path, dest: &str) -> Result<ConfinedFile> {
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        bail!(
            "preview.overlay_files destination '{dest}' must be a path inside the .app without '..' or a leading '/'"
        );
    }
    let mut cur = app_canon.to_path_buf();
    let mut leaf_is_file = false;
    for c in rel.components() {
        cur.push(c);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ConfinedFile::NotFound);
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "inspecting preview.overlay_files destination '{dest}' in {}",
                        app_canon.display()
                    )
                });
            }
        };
        if meta.file_type().is_symlink() {
            bail!(
                "preview.overlay_files destination '{dest}' goes through a symlink ({}); overlays replace regular files inside the .app only",
                cur.strip_prefix(app_canon).unwrap_or(&cur).display()
            );
        }
        leaf_is_file = meta.is_file();
    }
    if !leaf_is_file {
        bail!("preview.overlay_files destination '{dest}' is not a regular file");
    }
    let abs = fs::canonicalize(&cur).with_context(|| format!("resolving {}", cur.display()))?;
    let Ok(on_disk) = abs.strip_prefix(app_canon).map(Path::to_path_buf) else {
        bail!("preview.overlay_files destination '{dest}' resolves outside the .app");
    };
    Ok(ConfinedFile::Found { abs, on_disk })
}

/// Resolve an existing relative path inside `app_canon` to its canonical on-disk relative path
/// without traversing symlinks, returning `None` if missing or not a confined regular file.
pub(crate) fn resolve_confined_rel_on_disk(app_canon: &Path, rel: &Path) -> Option<PathBuf> {
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    match lookup_confined_file(app_canon, rel, &rel.to_string_lossy()) {
        Ok(ConfinedFile::Found { on_disk, .. }) => Some(on_disk),
        Ok(ConfinedFile::NotFound) | Err(_) => None,
    }
}

/// `app_canon/rel`, an existing regular non-Mach-O file inside the bundle, and its path relative
/// to `app_canon` as named on disk. No component under the bundle may be a symlink (a symlinked
/// directory could lead outside the bundle or into `_CodeSignature`), and the name on disk is
/// checked again against the protected names.
fn confined_destination(app_canon: &Path, rel: &Path, dest: &str) -> Result<(PathBuf, PathBuf)> {
    let (dst, on_disk) = match lookup_confined_file(app_canon, rel, dest)? {
        ConfinedFile::Found { abs, on_disk } => (abs, on_disk),
        ConfinedFile::NotFound => bail!(
            "preview.overlay_files destination '{dest}' does not exist in {}",
            app_canon.display()
        ),
    };
    if let Some(what) = protected_dest(&on_disk) {
        bail!(
            "preview.overlay_files destination '{dest}' is {} on disk and would replace {what}",
            on_disk.display()
        );
    }
    let head = File::open(&dst)
        .and_then(head4)
        .with_context(|| format!("reading {}", dst.display()))?;
    if xcloom_core::macho::is_macho_magic(&head) {
        bail!(
            "preview.overlay_files destination '{dest}' is a Mach-O binary; overlays replace configuration files only"
        );
    }
    Ok((dst, on_disk))
}

/// One validated overlay destination resolved strictly against a canonical `.app` bundle on disk.
pub(crate) struct ResolvedOverlayTarget<'a> {
    pub(crate) file: &'a OverlayFile,
    /// Normalized relative destination path as recorded in reports.
    pub(crate) rel: PathBuf,
    /// Canonical absolute path of the existing target file inside the bundle.
    pub(crate) abs: PathBuf,
    /// On-disk path relative to the canonical bundle root (preserving stored case and Unicode
    /// normalization).
    pub(crate) on_disk: PathBuf,
}

/// Validate `files` and resolve every destination strictly against `app_canon` in one pass:
/// enforces [`MAX_OVERLAY_FILES`], normalized/lowercased destination uniqueness, symlink-free
/// confinement to existing regular non-Mach-O non-protected files inside `app_canon`, and on-disk
/// destination uniqueness (catching filesystem aliases such as APFS Unicode case folding and
/// NFC/NFD normalization). Shared by `preview_compat_audit` and [`prepare_overlay_plan_entries`].
pub(crate) fn resolve_overlay_targets<'a>(
    app_canon: &Path,
    files: &'a [OverlayFile],
) -> Result<Vec<ResolvedOverlayTarget<'a>>> {
    check_count(files.len())?;
    let rels = validate_unique_dests(files.iter().map(|f| f.dest.as_str()))?;
    let mut seen_on_disk: BTreeMap<PathBuf, &str> = BTreeMap::new();
    let mut resolved = Vec::with_capacity(files.len());
    for (file, rel) in files.iter().zip(rels) {
        let (abs, on_disk) = confined_destination(app_canon, &rel, &file.dest)?;
        if let Some(prev) = seen_on_disk.insert(on_disk.clone(), file.dest.as_str()) {
            bail!(
                "preview.overlay_files destination '{}' resolves to the same file on disk ({}) as '{}'",
                file.dest,
                on_disk.display(),
                prev
            );
        }
        resolved.push(ResolvedOverlayTarget {
            file,
            rel,
            abs,
            on_disk,
        });
    }
    Ok(resolved)
}

/// Write `bytes` to a unique sibling temp file next to `dst`, copying `dst`'s permissions, and
/// return its RAII [`tempfile::TempPath`] (which deletes the temp file on drop unless persisted).
fn stage_sibling_file(dst: &Path, bytes: &[u8]) -> Result<tempfile::TempPath> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .with_context(|| format!("determining parent directory of {}", dst.display()))?;
    let perms = fs::symlink_metadata(dst)
        .with_context(|| format!("reading metadata of {}", dst.display()))?
        .permissions();
    let mut staged = tempfile::Builder::new()
        .prefix(".xcloom-overlay-")
        .tempfile_in(parent)
        .with_context(|| format!("creating staged overlay file in {}", parent.display()))?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.flush())
        .with_context(|| format!("writing staged overlay for {}", dst.display()))?;
    staged.as_file().set_permissions(perms).with_context(|| {
        format!(
            "setting permissions on staged overlay for {}",
            dst.display()
        )
    })?;
    Ok(staged.into_temp_path())
}

/// Extracted `GoogleService-Info.plist` `REVERSED_CLIENT_ID` change for pure URL scheme planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GoogleClientIdSync {
    pub old_client_id: Option<String>,
    pub new_client_id: String,
}

/// One validated overlay entry prepared during Stage 1 for the pure side-by-side planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedOverlayEntry {
    pub dest_label: String,
    pub on_disk_rel: PathBuf,
    pub source_path: PathBuf,
    pub containing_bundle_rel: PathBuf,
    pub google_client_id_sync: Option<GoogleClientIdSync>,
    /// Pre-read bytes for small `GoogleService-Info.plist` overlays already read and parsed in
    /// Stage 1, avoiding a second read and closing TOCTOU before Stage 3 writes the file.
    pub preloaded_bytes: Option<Vec<u8>>,
}

/// Validate every overlay destination and source against `app_canon` without mutating disk,
/// returning metadata entries for the pure planner (holding no large file payloads in memory).
pub(crate) fn prepare_overlay_plan_entries(
    app_canon: &Path,
    files: &[OverlayFile],
) -> Result<Vec<PreparedOverlayEntry>> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let resolved = resolve_overlay_targets(app_canon, files)?;
    let mut entries = Vec::with_capacity(resolved.len());
    for target in resolved {
        let label = format!(
            "'{}' for '{}'",
            target.file.source.display(),
            target.file.dest
        );
        let (google_client_id_sync, preloaded_bytes) = if is_google_service_plist(&target.on_disk) {
            let new_bytes = read_source(&target.file.source, &label)?;
            let new_dict = parse_google_service_plist(&new_bytes, &target.file.source)?;
            let old_id = match xcloom_core::fs_safe::read_bounded_regular_bytes(
                &target.abs,
                MAX_OVERLAY_SOURCE_BYTES,
                Some(app_canon),
            ) {
                Ok(old_bytes) => parse_google_service_plist(&old_bytes, &target.abs)
                    .ok()
                    .as_ref()
                    .and_then(reversed_client_id),
                Err(_) => None,
            };
            let sync = reversed_client_id(&new_dict).map(|new_client_id| GoogleClientIdSync {
                old_client_id: old_id,
                new_client_id,
            });
            (sync, Some(new_bytes))
        } else {
            let head = head4(open_source(&target.file.source, &label)?)
                .with_context(|| format!("reading preview.overlay_files source {label}"))?;
            reject_macho_source(&head, &label)?;
            (None, None)
        };
        entries.push(PreparedOverlayEntry {
            dest_label: target.rel.to_string_lossy().into_owned(),
            on_disk_rel: target.on_disk.clone(),
            source_path: target.file.source.clone(),
            containing_bundle_rel: containing_bundle(&target.on_disk),
            google_client_id_sync,
            preloaded_bytes,
        });
    }
    Ok(entries)
}

/// Atomically replace planned overlay files inside `staged_app_canon`, staging one buffer at a
/// time to sibling temp files before committing via atomic rename. `Info.plist` URL scheme syncs
/// are applied separately from the pure planner's `PlannedPlistWrite` list.
///
/// Validates size and non-Mach-O invariants on `preloaded_bytes` as well as on disk sources so
/// direct callers cannot bypass overlay guards.
pub(crate) fn apply_planned_overlay_files(
    staged_app_canon: &Path,
    copies: &[super::plan::PlannedOverlayCopy],
) -> Result<()> {
    if copies.is_empty() {
        return Ok(());
    }
    check_count(copies.len())?;
    let mut staged_writes = Vec::with_capacity(copies.len());
    for copy in copies {
        let (dst_abs, _) =
            confined_destination(staged_app_canon, &copy.dest_rel, &copy.dest_label)?;
        let label = format!("'{}' for '{}'", copy.source_path.display(), copy.dest_label);
        let staged = match copy.preloaded_bytes.as_deref() {
            Some(bytes) => {
                if bytes.len() as u64 > MAX_OVERLAY_SOURCE_BYTES {
                    bail!(
                        "preview.overlay_files source {label} is {} bytes; an overlay file is at most 16 MiB",
                        bytes.len()
                    );
                }
                reject_macho_source(bytes, &label)?;
                stage_sibling_file(&dst_abs, bytes)?
            }
            None => {
                let bytes = read_source(&copy.source_path, &label)?;
                stage_sibling_file(&dst_abs, &bytes)?
            }
        };
        staged_writes.push((dst_abs, staged));
    }
    for (dst_abs, staged) in staged_writes {
        staged
            .persist(&dst_abs)
            .map_err(|e| e.error)
            .with_context(|| format!("replacing {}", dst_abs.display()))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "overlay_files_tests.rs"]
mod tests;
