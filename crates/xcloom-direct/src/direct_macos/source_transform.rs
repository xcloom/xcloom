//! Zero-mirror pure Swift source transform pipeline and `-vfsoverlay` YAML emitter
//! (`use-external-names: false`).
//!
//! Design invariants:
//! - Only `.swift` files actually modified by the ordered [`TransformPipeline`] are materialized
//!   under `<cache_dir>/transformed-src/<sha256>/<leaf>.swift` via atomic `NamedTempFile` writes.
//!   Unmodified files stay [`SwiftSourceView::Disk`] with zero extra disk writes and zero
//!   whole-repo mirror staging directories.
//! - Every `.swift` source read goes through [`SwiftSourceReader`] (keeping
//!   `bare-swift-source-reads == 0`).
//! - Overlay YAML files set `"use-external-names": false` so diagnostics, `#filePath`, DWARF
//!   `DIFile`, `.d`, `.abi.json`, and `.swiftmodule` always report the original real source path.
//! - Incremental `xcodebuild` / `swift-driver` callers use a **stable** per-`(scope, variant_id)`
//!   overlay filename (`<cache_dir>/vfs-overlays/<scope16>-<variant16>.yaml`) atomically updated
//!   when shadow contents change so editing File A recompiles File A incrementally without
//!   invalidating untouched File B or unrelated targets.

use super::action_plan::{SwiftSourceInput, SwiftSourceReader, MAX_SWIFT_SOURCE_BYTES};
use super::variant::{
    BuildVariant, BuildVariantId, SourceTransformKind, XCLOOM_VFS_OVERLAYS_DIR_NAME,
};
use crate::pbxproj_build::display_rel;
use crate::spm_graph::StatHashCache;
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use xcloom_branches::rewrite_swiftui_source_tags_line_preserving;

/// Result of running [`TransformPipeline::apply_source`] on one Swift source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformSourceOutcome {
    pub source: String,
    pub modified: bool,
    pub tagged_sites: usize,
}

/// Ordered pure Swift source transform pipeline driven by a [`BuildVariant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformPipeline {
    passes: Vec<SourceTransformKind>,
    variant_id: BuildVariantId,
}

impl TransformPipeline {
    pub fn for_variant(variant: &BuildVariant) -> Self {
        Self {
            passes: variant.enabled_transforms(),
            variant_id: variant.id(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.passes.is_empty()
    }

    pub fn passes(&self) -> &[SourceTransformKind] {
        &self.passes
    }

    pub fn variant_id(&self) -> &BuildVariantId {
        &self.variant_id
    }

    /// Apply all enabled pure passes in order to `source` without touching disk.
    ///
    /// Lex or brace errors in the lightweight Swift tokenizer (for example Swift 5.7+ bare-slash
    /// regexes `/\"([^\"]*)\"/`, `#if`-split opening braces, or half-typed edits during live
    /// preview) fall back cleanly to an unmodified pass-through (`modified = false`) so
    /// `swift-frontend` either compiles valid modern Swift or emits real compiler diagnostics.
    pub fn apply_source(&self, source: &str, rel_path: &str) -> Result<TransformSourceOutcome> {
        if self.passes.is_empty() {
            return Ok(TransformSourceOutcome {
                source: source.to_string(),
                modified: false,
                tagged_sites: 0,
            });
        }
        let mut current = source.to_string();
        let mut modified = false;
        let mut tagged_sites = 0usize;
        let hint = (!rel_path.trim().is_empty()).then_some(rel_path);
        for pass in &self.passes {
            match pass {
                SourceTransformKind::SourceTags => {
                    if let Ok(res) = rewrite_swiftui_source_tags_line_preserving(&current, hint)
                        && res.rewritten_count > 0
                        && res.rewritten_source != current
                    {
                        current = res.rewritten_source;
                        modified = true;
                        tagged_sites += res.tagged_sites.len();
                    }
                }
            }
        }
        Ok(TransformSourceOutcome {
            source: current,
            modified,
            tagged_sites,
        })
    }
}

/// Single virtual-to-external file mapping inside an LLVM `-vfsoverlay` YAML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsOverlayMapping {
    pub virtual_path: PathBuf,
    pub external_path: PathBuf,
}

/// Summary of preparing a repo-wide `-vfsoverlay` for `xcodebuild` fallback or hybrid delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoSourceTagsOverlay {
    pub overlay_path: Option<PathBuf>,
    pub swift_files_scanned: usize,
    pub swift_files_transformed: usize,
    pub tagged_sites: usize,
}

/// Compute a canonical repo-relative path for `xcloom.src:` source tags so Direct App, Direct
/// local SPM, Direct hot-patch, and `xcodebuild` fallback stamp identical tag paths.
pub(super) fn canonical_tag_rel(file: &Path, canon_repo_root: &Path) -> String {
    let canon_file = fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    display_rel(&canon_file, canon_repo_root)
}

fn sanitize_transformed_leaf(original_path: &Path) -> String {
    let raw = original_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Source.swift");
    let mut cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != '\0')
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        "Source.swift".to_string()
    } else if trimmed
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("swift"))
    {
        trimmed.to_string()
    } else {
        format!("{trimmed}.swift")
    }
}

pub(super) fn atomic_write_content_addressed_file(dst: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.file_type().is_file()
        && meta.len() == bytes.len() as u64
    {
        return Ok(());
    }
    let parent = dst
        .parent()
        .ok_or_else(|| anyhow::anyhow!("content-addressed path {} has no parent", dst.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".xcloom-vfs-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .with_context(|| format!("creating temporary file in {}", parent.display()))?;
    tmp.write_all(bytes)
        .with_context(|| format!("writing temporary file for {}", dst.display()))?;
    tmp.flush()?;
    match tmp.persist_noclobber(dst) {
        Ok(_) => Ok(()),
        Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(meta) = fs::symlink_metadata(dst)
                && meta.file_type().is_file()
                && meta.len() == bytes.len() as u64
            {
                return Ok(());
            }
            err.file
                .persist(dst)
                .map(|_| ())
                .map_err(|e| anyhow::anyhow!("persisting {}: {}", dst.display(), e.error))
        }
        Err(err) => Err(anyhow::anyhow!(
            "persisting {}: {}",
            dst.display(),
            err.error
        )),
    }
}

/// Atomically replace a stable overlay YAML file only when its bytes differ from disk (preserving
/// mtime on no-op builds while updating atomically under concurrent readers).
fn atomic_replace_if_changed(dst: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.file_type().is_file()
        && let Ok(existing) = xcloom_core::fs_safe::read_bounded_regular_bytes(
            dst,
            MAX_SWIFT_SOURCE_BYTES,
            dst.parent(),
        )
        && existing == bytes
    {
        return Ok(());
    }
    let parent = dst
        .parent()
        .ok_or_else(|| anyhow::anyhow!("overlay path {} has no parent", dst.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".xcloom-vfs-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .with_context(|| format!("creating temporary overlay in {}", parent.display()))?;
    tmp.write_all(bytes)
        .with_context(|| format!("writing temporary overlay for {}", dst.display()))?;
    tmp.flush()?;
    tmp.persist(dst)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("persisting {}: {}", dst.display(), e.error))
}

/// Materialize one transformed Swift file at `<cache_dir>/transformed-src/<sha256>/<leaf>.swift`.
///
/// Enforces [`MAX_SWIFT_SOURCE_BYTES`], confines the leaf filename strictly under
/// `<cache_dir>/transformed-src/<sha256>/`, and writes atomically via `NamedTempFile`.
pub fn materialize_transformed_swift_file(
    cache_dir: &Path,
    original_path: &Path,
    bytes: &[u8],
) -> Result<(PathBuf, [u8; 32])> {
    if bytes.len() as u64 > MAX_SWIFT_SOURCE_BYTES {
        bail!(
            "transformed Swift source for {} exceeds {} byte limit ({} bytes)",
            original_path.display(),
            MAX_SWIFT_SOURCE_BYTES,
            bytes.len()
        );
    }
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let digest_hex = hex::encode(digest);
    let leaf = sanitize_transformed_leaf(original_path);
    let root = cache_dir.join("transformed-src");
    let dst = root.join(&digest_hex).join(&leaf);
    atomic_write_content_addressed_file(&dst, bytes)?;
    let canonical_dst = fs::canonicalize(&dst).unwrap_or(dst);
    Ok((canonical_dst, digest))
}

fn push_unique_path(out: &mut Vec<PathBuf>, p: PathBuf) {
    if !out.contains(&p) {
        out.push(p);
    }
}

fn expand_darwin_path_aliases(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let lexical = lexical_normalize_abs(path);
    push_unique_path(&mut out, lexical.clone());
    if let Ok(canon) = fs::canonicalize(path) {
        push_unique_path(&mut out, canon);
    } else if let (Some(parent), Some(leaf)) = (lexical.parent(), lexical.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        push_unique_path(&mut out, canon_parent.join(leaf));
    }
    let snapshot = out.clone();
    for p in snapshot {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix("/private/var/") {
            push_unique_path(&mut out, PathBuf::from(format!("/var/{rest}")));
        } else if let Some(rest) = s.strip_prefix("/var/") {
            push_unique_path(&mut out, PathBuf::from(format!("/private/var/{rest}")));
        } else if let Some(rest) = s.strip_prefix("/private/tmp/") {
            push_unique_path(&mut out, PathBuf::from(format!("/tmp/{rest}")));
        } else if let Some(rest) = s.strip_prefix("/tmp/") {
            push_unique_path(&mut out, PathBuf::from(format!("/private/tmp/{rest}")));
        }
    }
    out
}

fn lexical_normalize_abs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Serialize)]
struct VfsOverlayDoc {
    version: u32,
    #[serde(rename = "case-sensitive")]
    case_sensitive: bool,
    #[serde(rename = "use-external-names")]
    use_external_names: bool,
    roots: Vec<VfsOverlayDir>,
}

#[derive(Serialize)]
struct VfsOverlayDir {
    name: String,
    #[serde(rename = "type")]
    entry_type: &'static str,
    contents: Vec<VfsOverlayFile>,
}

#[derive(Serialize)]
struct VfsOverlayFile {
    name: String,
    #[serde(rename = "type")]
    entry_type: &'static str,
    #[serde(rename = "external-contents")]
    external_contents: String,
}

fn build_vfsoverlay_json(mappings: &[VfsOverlayMapping]) -> Result<Option<String>> {
    if mappings.is_empty() {
        return Ok(None);
    }
    let mut by_dir: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for m in mappings {
        let ext_canon = fs::canonicalize(&m.external_path)
            .unwrap_or_else(|_| lexical_normalize_abs(&m.external_path));
        let ext_str = ext_canon.display().to_string();
        for vpath in expand_darwin_path_aliases(&m.virtual_path) {
            if !vpath.is_absolute() {
                continue;
            }
            let Some(parent) = vpath.parent().filter(|p| !p.as_os_str().is_empty()) else {
                continue;
            };
            let Some(leaf) = vpath.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if leaf.is_empty() {
                continue;
            }
            by_dir
                .entry(parent.display().to_string())
                .or_default()
                .insert(leaf.to_string(), ext_str.clone());
        }
    }
    if by_dir.is_empty() {
        return Ok(None);
    }

    let roots = by_dir
        .into_iter()
        .map(|(dir_name, files)| VfsOverlayDir {
            name: dir_name,
            entry_type: "directory",
            contents: files
                .into_iter()
                .map(|(name, external_contents)| VfsOverlayFile {
                    name,
                    entry_type: "file",
                    external_contents,
                })
                .collect(),
        })
        .collect();

    let doc = VfsOverlayDoc {
        version: 0,
        case_sensitive: false,
        use_external_names: false,
        roots,
    };
    Ok(Some(serde_json::to_string_pretty(&doc)?))
}

/// Serialize a deterministic LLVM VFS overlay YAML (`version: 0`, `case-sensitive: false`,
/// `use-external-names: false`) and write it atomically to
/// `<cache_dir>/vfs-overlays/<sha256>.yaml`.
///
/// Returns `Ok(None)` when `mappings` yields no valid absolute path entries.
pub fn emit_content_addressed_vfsoverlay(
    cache_dir: &Path,
    mappings: &[VfsOverlayMapping],
) -> Result<Option<PathBuf>> {
    let Some(json_yaml) = build_vfsoverlay_json(mappings)? else {
        return Ok(None);
    };
    let digest_hex = hex::encode(Sha256::digest(json_yaml.as_bytes()));
    let dst = cache_dir
        .join(XCLOOM_VFS_OVERLAYS_DIR_NAME)
        .join(format!("{digest_hex}.yaml"));
    atomic_write_content_addressed_file(&dst, json_yaml.as_bytes())?;
    Ok(Some(fs::canonicalize(&dst).unwrap_or(dst)))
}

/// Serialize a deterministic LLVM VFS overlay YAML (`version: 0`, `case-sensitive: false`,
/// `use-external-names: false`) to a **stable** per-`(scope_key, variant_id)` path
/// `<cache_dir>/vfs-overlays/<scope16>-<variant16>.yaml`, atomically replacing it only when its
/// contents change so `swift-driver` / `xcodebuild` incremental builds stay valid across edits.
pub fn emit_stable_vfsoverlay(
    cache_dir: &Path,
    scope_key: &str,
    variant: &BuildVariant,
    mappings: &[VfsOverlayMapping],
) -> Result<Option<PathBuf>> {
    let Some(json_yaml) = build_vfsoverlay_json(mappings)? else {
        return Ok(None);
    };
    let scope_hex = hex::encode(Sha256::digest(scope_key.as_bytes()));
    let scope16 = &scope_hex[..16];
    let variant_id = variant.id();
    let variant16 = variant_id.short_hex();
    let dst = cache_dir
        .join(XCLOOM_VFS_OVERLAYS_DIR_NAME)
        .join(format!("{scope16}-{variant16}.yaml"));
    atomic_replace_if_changed(&dst, json_yaml.as_bytes())?;
    Ok(Some(fs::canonicalize(&dst).unwrap_or(dst)))
}

/// Resolved Swift source views for one compilation target (`Disk` for untouched files, `Virtual`
/// with materialized content-addressed shadow path for transformed files).
#[derive(Debug, Clone)]
pub(super) struct ResolvedTargetSwiftSources {
    pub(super) inputs: Vec<SwiftSourceInput>,
    pub(super) transformed_count: usize,
    pub(super) tagged_sites: usize,
    pub(super) variant: BuildVariant,
}

/// Push `virtual_path -> external_path` plus canonical and macOS `/var` <-> `/private/var`,
/// `/tmp` <-> `/private/tmp` symlink aliases so LLVM's `RedirectingFileSystem` hits regardless
/// of whether `xcodebuild` or `swift-frontend` passes a symlinked or canonical source path.
fn push_vfsoverlay_mappings_with_aliases(
    mappings: &mut Vec<VfsOverlayMapping>,
    virtual_path: &Path,
    external_path: &Path,
) {
    let mut push_with_darwin_aliases = |p: &Path| {
        mappings.push(VfsOverlayMapping {
            virtual_path: p.to_path_buf(),
            external_path: external_path.to_path_buf(),
        });
        if let Some(s) = p.to_str() {
            let alias = if let Some(rest) = s.strip_prefix("/private/var/") {
                Some(PathBuf::from(format!("/var/{rest}")))
            } else if let Some(rest) = s.strip_prefix("/var/") {
                Some(PathBuf::from(format!("/private/var/{rest}")))
            } else if let Some(rest) = s.strip_prefix("/private/tmp/") {
                Some(PathBuf::from(format!("/tmp/{rest}")))
            } else {
                s.strip_prefix("/tmp/")
                    .map(|rest| PathBuf::from(format!("/private/tmp/{rest}")))
            };
            if let Some(vp) = alias {
                mappings.push(VfsOverlayMapping {
                    virtual_path: vp,
                    external_path: external_path.to_path_buf(),
                });
            }
        }
    };
    push_with_darwin_aliases(virtual_path);
    if let Ok(canon) = fs::canonicalize(virtual_path)
        && canon != virtual_path
    {
        push_with_darwin_aliases(&canon);
    }
}

impl ResolvedTargetSwiftSources {
    /// Resolve every Swift file in `swift_paths_sorted` (`(key_rel_path, real_path)`) through
    /// [`TransformPipeline`] and [`SwiftSourceReader`], stamping source tags with canonical paths
    /// relative to `canon_repo_root` while preserving `key_rel_path` on [`SwiftSourceInput`] for
    /// cross-worktree/package-relative cache key portability.
    pub(super) fn resolve(
        swift_paths_sorted: &[(String, PathBuf)],
        canon_repo_root: &Path,
        variant: &BuildVariant,
        cache_dir: &Path,
        stat_cache: &StatHashCache,
    ) -> Result<Self> {
        let pipeline = TransformPipeline::for_variant(variant);
        if pipeline.is_empty() {
            let resolve_disk = |(rel, abs): &(String, PathBuf)| -> Result<SwiftSourceInput> {
                SwiftSourceInput::from_disk_with_stat_cache(abs.clone(), rel.clone(), stat_cache)
            };
            let inputs: Vec<SwiftSourceInput> = if swift_paths_sorted.len() >= 16 {
                swift_paths_sorted
                    .par_iter()
                    .map(resolve_disk)
                    .collect::<Result<Vec<_>>>()?
            } else {
                swift_paths_sorted
                    .iter()
                    .map(resolve_disk)
                    .collect::<Result<Vec<_>>>()?
            };
            return Ok(Self {
                inputs,
                transformed_count: 0,
                tagged_sites: 0,
                variant: *variant,
            });
        }

        let variant_id = pipeline.variant_id().to_string();
        let resolve_one = |(rel, abs): &(String, PathBuf)| -> Result<(SwiftSourceInput, usize)> {
            // Read once through the bounded `SwiftSourceReader` and record `(stat_stamp, sha256)`
            // directly from that verified open descriptor (for both modified and unmodified
            // branches) so `receipt.rs` `snapshot_touched_entries()` always captures real local
            // SPM & Xcode `.swift` inputs with zero double disk read and zero check-then-read
            // TOCTOU window.
            let (raw, meta) = SwiftSourceReader::read_utf8_with_metadata(abs)?;
            let raw_digest = stat_cache.record_verified_file(abs, &meta, raw.as_bytes());
            let tag_rel = canonical_tag_rel(abs, canon_repo_root);
            let outcome = pipeline.apply_source(&raw, &tag_rel)?;
            if !outcome.modified {
                let byte_len = raw.len() as u64;
                return Ok((
                    SwiftSourceInput::from_precomputed(
                        abs.clone(),
                        rel.clone(),
                        raw_digest,
                        byte_len,
                    ),
                    0,
                ));
            }
            let bytes = outcome.source.into_bytes();
            let (shadow_path, content_sha256) =
                materialize_transformed_swift_file(cache_dir, abs, &bytes)?;
            // Rule 2: prime StatHashCache against the resolved shadow path so subsequent
            // hash_file(effective_path) calls observe the transformed bytes.
            let _ = stat_cache.hash_file(&shadow_path);
            Ok((
                SwiftSourceInput::from_virtual_shadow(
                    abs.clone(),
                    rel.clone(),
                    shadow_path,
                    variant_id.clone(),
                    content_sha256,
                    bytes,
                ),
                outcome.tagged_sites,
            ))
        };

        let resolved: Vec<(SwiftSourceInput, usize)> = if swift_paths_sorted.len() >= 8 {
            swift_paths_sorted
                .par_iter()
                .map(resolve_one)
                .collect::<Result<Vec<_>>>()?
        } else {
            swift_paths_sorted
                .iter()
                .map(resolve_one)
                .collect::<Result<Vec<_>>>()?
        };

        let mut inputs = Vec::with_capacity(resolved.len());
        let mut transformed_count = 0usize;
        let mut tagged_sites = 0usize;
        for (inp, sites) in resolved {
            if inp.is_virtual() {
                transformed_count += 1;
            }
            tagged_sites += sites;
            inputs.push(inp);
        }
        Ok(Self {
            inputs,
            transformed_count,
            tagged_sites,
            variant: *variant,
        })
    }

    pub(super) fn has_virtual(&self) -> bool {
        self.transformed_count > 0
    }

    /// Effective on-disk path for every input (materialized shadow path when `Virtual`, real
    /// source path when `Disk`) — enforces Rule 1 & Rule 2 across `keys.rs`, `swift_abi.rs`,
    /// `cache_state.rs`, `two_pass.rs`, and `explicit_scan_cache.rs`.
    pub(super) fn effective_paths(&self) -> Vec<PathBuf> {
        self.inputs
            .iter()
            .map(|inp| inp.effective_path().to_path_buf())
            .collect()
    }

    /// Map `raw_path` (either `real_path` or `compile_cwd.join(input_arg)`) to its effective
    /// shadow path when virtualized.
    pub(super) fn shadow_map_for_inputs(
        &self,
        compile_cwd: &Path,
        compiler_input_args: &[String],
    ) -> BTreeMap<PathBuf, PathBuf> {
        let mut map = BTreeMap::new();
        for (inp, arg) in self.inputs.iter().zip(compiler_input_args.iter()) {
            let Some(shadow) = inp.shadow_path() else {
                continue;
            };
            let arg_p = Path::new(arg);
            let visible = if arg_p.is_absolute() {
                arg_p.to_path_buf()
            } else {
                compile_cwd.join(arg_p)
            };
            map.insert(visible.clone(), shadow.to_path_buf());
            if let Ok(c) = fs::canonicalize(&visible) {
                map.insert(c, shadow.to_path_buf());
            }
            map.insert(inp.real_path.clone(), shadow.to_path_buf());
            if let Ok(c) = fs::canonicalize(&inp.real_path) {
                map.insert(c, shadow.to_path_buf());
            }
        }
        map
    }

    /// Emit a stable per-`(scope, variant_id)` `-vfsoverlay` YAML mapping compiler-visible paths
    /// (resolved against `compile_cwd` when relative, plus `real_path`) to their materialized
    /// shadow paths so incremental `swiftc` preserves `master.priors` across edits.
    pub(super) fn emit_overlay_for_compile_inputs(
        &self,
        cache_dir: &Path,
        scope_key: &str,
        compile_cwd: &Path,
        compiler_input_args: &[String],
    ) -> Result<Option<PathBuf>> {
        if !self.has_virtual() {
            return Ok(None);
        }
        let mut mappings = Vec::new();
        for (inp, arg) in self.inputs.iter().zip(compiler_input_args.iter()) {
            let Some(shadow) = inp.shadow_path() else {
                continue;
            };
            let arg_p = Path::new(arg);
            let visible = if arg_p.is_absolute() {
                arg_p.to_path_buf()
            } else {
                compile_cwd.join(arg_p)
            };
            push_vfsoverlay_mappings_with_aliases(&mut mappings, &visible, shadow);
            push_vfsoverlay_mappings_with_aliases(&mut mappings, &inp.real_path, shadow);
        }
        emit_stable_vfsoverlay(cache_dir, scope_key, &self.variant, &mappings)
    }
}

/// Prepare a `-vfsoverlay` YAML for a single hot-patch target (called from `hot.rs` when
/// `DirectHotIndex.variant.source_tags` is enabled). Uses canonical repo-relative tag paths so
/// hot-patched objects match baseline `xcloom.src:` tags identically.
pub(super) fn prepare_hot_target_vfsoverlay(
    source_root: &Path,
    swift_files_abs: &[PathBuf],
    variant: &BuildVariant,
    cache_dir: &Path,
) -> Result<Option<PathBuf>> {
    let pipeline = TransformPipeline::for_variant(variant);
    if pipeline.is_empty() || swift_files_abs.is_empty() {
        return Ok(None);
    }
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let mut mappings = Vec::new();
    for abs in swift_files_abs {
        if !abs.is_file() {
            continue;
        }
        let tag_rel = canonical_tag_rel(abs, &canon_root);
        let raw = SwiftSourceReader::read_utf8(abs)?;
        let outcome = pipeline.apply_source(&raw, &tag_rel)?;
        if outcome.modified {
            let (shadow_path, _) =
                materialize_transformed_swift_file(cache_dir, abs, outcome.source.as_bytes())?;
            push_vfsoverlay_mappings_with_aliases(&mut mappings, abs, &shadow_path);
        }
    }
    emit_content_addressed_vfsoverlay(cache_dir, &mappings)
}

const SKIP_REPO_OVERLAY_DIRS: &[&str] = &[
    ".git",
    ".xcloom",
    ".swiftpm",
    ".build",
    "DerivedData",
    "Pods",
    "Carthage",
    "SourcePackages",
    "node_modules",
    "vendor",
    "target",
    ".cocoapods",
];

fn collect_first_party_swift_files(
    canon_root: &Path,
    cur: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if depth > 24 || !cur.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(cur)
        .with_context(|| format!("reading {}", cur.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if SKIP_REPO_OVERLAY_DIRS
                .iter()
                .any(|skip| skip.eq_ignore_ascii_case(name))
            {
                continue;
            }
            collect_first_party_swift_files(canon_root, &path, depth + 1, out)?;
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
        {
            let rel = canonical_tag_rel(&path, canon_root);
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Scan first-party `.swift` files under `repo_root` via [`SwiftSourceReader`], materialize ONLY
/// files modified by the `--source-tags` transform under `<cache_dir>/transformed-src/<sha256>/`,
/// and emit a **stable** per-`(repo_root, variant_id)` `-vfsoverlay` YAML for `xcodebuild`
/// (`OTHER_SWIFT_FLAGS`) or hybrid delegation with zero whole-repo mirroring.
pub fn prepare_repo_source_tags_vfsoverlay(
    repo_root: &Path,
    cache_dir: &Path,
) -> Result<RepoSourceTagsOverlay> {
    let variant = BuildVariant {
        source_tags: true,
        ..BuildVariant::plain()
    };
    prepare_repo_source_tags_vfsoverlay_for_variant(repo_root, &variant, cache_dir)
}

/// Variant-scoped form of [`prepare_repo_source_tags_vfsoverlay`] keying the stable overlay path
/// by `(canonical_repo_root, variant_id)`.
pub fn prepare_repo_source_tags_vfsoverlay_for_variant(
    repo_root: &Path,
    variant: &BuildVariant,
    cache_dir: &Path,
) -> Result<RepoSourceTagsOverlay> {
    let abs_repo_root = if repo_root.is_absolute() {
        repo_root.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(repo_root)
    };
    let canon_root = fs::canonicalize(&abs_repo_root).unwrap_or_else(|_| abs_repo_root.clone());
    let mut swift_files = Vec::new();
    collect_first_party_swift_files(&canon_root, &canon_root, 0, &mut swift_files)?;
    let pipeline = TransformPipeline::for_variant(variant);
    struct RepoTaggedFile {
        rel: String,
        canon_abs: PathBuf,
        shadow_path: PathBuf,
    }
    let results: Vec<(Option<RepoTaggedFile>, usize)> = swift_files
        .par_iter()
        .map(|(rel, abs)| -> Result<(Option<RepoTaggedFile>, usize)> {
            let raw = SwiftSourceReader::read_utf8(abs)?;
            let outcome = pipeline.apply_source(&raw, rel)?;
            if !outcome.modified {
                return Ok((None, 0));
            }
            let (shadow_path, _) =
                materialize_transformed_swift_file(cache_dir, abs, outcome.source.as_bytes())?;
            Ok((
                Some(RepoTaggedFile {
                    rel: rel.clone(),
                    canon_abs: abs.clone(),
                    shadow_path,
                }),
                outcome.tagged_sites,
            ))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut mappings = Vec::new();
    let mut tagged_sites = 0usize;
    let mut swift_files_transformed = 0usize;
    for (entry, sites) in results {
        tagged_sites += sites;
        if let Some(f) = entry {
            swift_files_transformed += 1;
            push_vfsoverlay_mappings_with_aliases(&mut mappings, &f.canon_abs, &f.shadow_path);
            if abs_repo_root != canon_root {
                let raw_abs = abs_repo_root.join(&f.rel);
                push_vfsoverlay_mappings_with_aliases(&mut mappings, &raw_abs, &f.shadow_path);
            }
        }
    }
    let scope_key = format!("repo:{}", canon_root.display());
    let overlay_path = emit_stable_vfsoverlay(cache_dir, &scope_key, variant, &mappings)?;
    Ok(RepoSourceTagsOverlay {
        overlay_path,
        swift_files_scanned: swift_files.len(),
        swift_files_transformed,
        tagged_sites,
    })
}

/// Format an overlay path safely for an Xcode `OTHER_SWIFT_FLAGS=...` build-setting value,
/// double-quoting and escaping `\`, `"`, and `$` whenever the path contains whitespace or
/// shell/Xcode metacharacters (`$`, `"`, `'`, `\`, `(`, `)`).
fn quote_xcode_other_swift_flag_path(raw: &str) -> String {
    let needs_quoting = raw.bytes().any(|b| {
        b.is_ascii_whitespace()
            || matches!(
                b,
                b'$' | b'"' | b'\'' | b'\\' | b'(' | b')' | b';' | b'&' | b'|' | b'<' | b'>' | b'`'
            )
    });
    if !needs_quoting {
        return raw.to_string();
    }
    let mut escaped = String::with_capacity(raw.len() + 8);
    escaped.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '$' => escaped.push_str("\\$"),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

/// Append `-vfsoverlay <path>` to an `OTHER_SWIFT_FLAGS=...` xcodebuild assignment, merging cleanly
/// with any existing `OTHER_SWIFT_FLAGS=` entry in `args` so earlier flags (such as
/// `-enable-implicit-dynamic`) are never overwritten.
pub fn merge_vfsoverlay_into_xcodebuild_args(args: &mut Vec<String>, overlay_path: &Path) {
    let overlay_str = overlay_path.display().to_string();
    let quoted = quote_xcode_other_swift_flag_path(&overlay_str);
    let suffix = format!("-vfsoverlay {quoted}");
    if let Some(existing) = args
        .iter_mut()
        .rev()
        .find(|a| a.starts_with("OTHER_SWIFT_FLAGS="))
    {
        if !existing.contains(&suffix) {
            existing.push(' ');
            existing.push_str(&suffix);
        }
    } else {
        args.push(format!("OTHER_SWIFT_FLAGS=$(inherited) {suffix}"));
    }
}

#[cfg(test)]
#[path = "source_transform_tests.rs"]
mod tests;
