//! Deterministic `.tar.gz`/`.tgz` UX repro pack writer and bounded SHA-256 verifier.

use super::paths::{
    reject_symlink_components, resolve_canonical_prefix_path, validate_ux_repro_pack_path,
    write_bytes_atomic_nofollow,
};
use super::replay::EmittedReplayFlow;
use super::sanitize::effective_findings_count;
use super::{
    UxReproPackEntry, UxReproPackManifest, UxVerifyPackResult, GZIP_MAGIC,
    MAX_REPRO_PACK_COMPRESSED_BYTES, MAX_REPRO_PACK_ENTRIES, MAX_REPRO_PACK_UNCOMPRESSED_BYTES,
    UX_REPORT_SCHEMA_VERSION, UX_REPRO_PACK_FORMAT,
};
use crate::ux_explore::audit::UxExploreGraph;
use anyhow::{bail, Context, Result};
use flate2::{Compression, GzBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use xcloom_core::sha256_hex;

pub(super) fn ensure_safe_repro_pack_destination(
    repro_pack_path: &Path,
    canon_graph_file: &Path,
) -> Result<()> {
    validate_ux_repro_pack_path(repro_pack_path)?;
    let resolved_pack = resolve_canonical_prefix_path(repro_pack_path)?;
    if resolved_pack == canon_graph_file {
        bail!(
            "refusing to overwrite input graph_path '{}' with repro_pack",
            repro_pack_path.display()
        );
    }
    if let Ok(meta) = fs::symlink_metadata(repro_pack_path) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlinked repro_pack destination '{}'",
                repro_pack_path.display()
            );
        }
        if meta.is_dir() {
            bail!(
                "repro_pack destination '{}' is a directory",
                repro_pack_path.display()
            );
        }
        if meta.len() > 0 {
            let mut f = File::open(repro_pack_path).with_context(|| {
                format!(
                    "inspecting existing repro_pack {}",
                    repro_pack_path.display()
                )
            })?;
            let mut magic = [0u8; 2];
            let n = f.read(&mut magic)?;
            if n < 2 || &magic != GZIP_MAGIC {
                bail!(
                    "refusing to overwrite existing non-gzip file '{}' with repro_pack",
                    repro_pack_path.display()
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_deterministic_repro_pack(
    repro_pack_path: &Path,
    canon_graph_file: &Path,
    graph: &UxExploreGraph,
    sanitized_graph_json: &[u8],
    html_bytes: &[u8],
    replay_flows: &[EmittedReplayFlow],
    raw_assets: BTreeMap<String, Vec<u8>>,
    missing_assets: &[String],
) -> Result<UxReproPackManifest> {
    ensure_safe_repro_pack_destination(repro_pack_path, canon_graph_file)?;
    if let Some(parent) = repro_pack_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        reject_symlink_components(parent, "repro_pack parent")?;
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "creating parent directory for {}",
                repro_pack_path.display()
            )
        })?;
    }

    let mut archive_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    archive_files.insert("ux-graph.json".to_string(), sanitized_graph_json.to_vec());
    archive_files.insert("index.html".to_string(), html_bytes.to_vec());
    for flow in replay_flows {
        archive_files.insert(flow.rel_path.clone(), flow.yaml.as_bytes().to_vec());
    }
    for (norm_rel, png_bytes) in raw_assets {
        archive_files.insert(format!("assets/{norm_rel}"), png_bytes);
    }

    let entries: Vec<UxReproPackEntry> = archive_files
        .iter()
        .map(|(path, data)| UxReproPackEntry {
            path: path.clone(),
            bytes: data.len() as u64,
            sha256: sha256_hex(data),
        })
        .collect();

    let manifest = UxReproPackManifest {
        schema_version: UX_REPORT_SCHEMA_VERSION,
        format: UX_REPRO_PACK_FORMAT.to_string(),
        bundle_id: graph.bundle_id.clone(),
        device_name: graph.device_name.clone(),
        verdict: graph.verdict.clone(),
        nodes_count: graph.nodes.len(),
        edges_count: graph.edges.len(),
        findings_count: effective_findings_count(graph),
        replay_flows_count: replay_flows.len(),
        missing_assets: missing_assets.to_vec(),
        files: entries,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).context("serializing repro pack manifest.json")?;
    archive_files.insert("manifest.json".to_string(), manifest_bytes);

    let gz_encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    let mut tar_builder = tar::Builder::new(gz_encoder);
    for (entry_path, data) in &archive_files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, entry_path, data.as_slice())
            .with_context(|| format!("adding '{entry_path}' to repro pack"))?;
    }
    let gz_encoder = tar_builder
        .into_inner()
        .context("finalizing repro pack tar archive")?;
    let gz_bytes = gz_encoder
        .finish()
        .context("finalizing repro pack gzip stream")?;

    write_bytes_atomic_nofollow(repro_pack_path, &gz_bytes)?;
    Ok(manifest)
}

/// Strictly validate an archive entry path inside a UX repro pack.
/// Rejects absolute paths, `..` traversal components, `./` aliases, `//`, `\`, `:`, and NUL bytes,
/// while allowing valid filenames containing consecutive dots such as `assets/nodes/n0..png`.
fn validate_archive_entry_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("empty archive entry path in repro pack");
    }
    if raw.contains('\0') || raw.contains('\\') || raw.contains(':') {
        bail!("unsafe archive entry path '{raw}' in repro pack");
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        bail!("unsafe archive entry path '{raw}' in repro pack");
    }
    let mut segments: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    bail!("unsafe archive entry path '{raw}' in repro pack");
                }
                segments.push(s.into_owned());
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                bail!(
                    "unsafe or non-canonical archive entry path '{raw}' in repro pack (leading ./ and .. are forbidden)"
                );
            }
        }
    }
    if segments.is_empty() {
        bail!("empty archive entry path '{raw}' in repro pack");
    }
    let canonical = segments.join("/");
    if canonical != raw {
        bail!("non-canonical archive entry path '{raw}' in repro pack (expected '{canonical}')");
    }
    Ok(canonical)
}

pub(super) fn verify_ux_repro_pack_with_caps(
    path: &Path,
    max_compressed_bytes: u64,
    max_uncompressed_bytes: u64,
) -> Result<UxReproPackManifest> {
    let raw_p = path.to_string_lossy();
    if raw_p.trim().is_empty() {
        bail!("pack_path must not be empty");
    }
    if raw_p.contains('\0') {
        bail!("pack_path must not contain NUL bytes");
    }
    reject_symlink_components(path, "pack_path")?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting repro pack {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked repro pack '{}'", path.display());
    }
    if !meta.is_file() {
        bail!("repro pack '{}' is not a regular file", path.display());
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts
        .open(path)
        .with_context(|| format!("opening repro pack {}", path.display()))?;
    let mut gz_bytes = Vec::new();
    file.take(max_compressed_bytes.saturating_add(1))
        .read_to_end(&mut gz_bytes)
        .with_context(|| format!("reading repro pack {}", path.display()))?;
    if gz_bytes.len() as u64 > max_compressed_bytes {
        bail!(
            "repro pack '{}' exceeds {} byte compressed size cap",
            path.display(),
            max_compressed_bytes
        );
    }
    if gz_bytes.len() < GZIP_MAGIC.len() || &gz_bytes[..GZIP_MAGIC.len()] != GZIP_MAGIC {
        bail!(
            "repro pack '{}' is not a valid gzip-compressed tar archive",
            path.display()
        );
    }

    // Bound decompressed stream directly on the GzDecoder to stop gzip bombs before tar reads them.
    let bounded_gz = flate2::read::GzDecoder::new(gz_bytes.as_slice())
        .take(max_uncompressed_bytes.saturating_add(1));
    // PAX and GNU long-name records are read whole by `tar`; the guard refuses large ones.
    let mut archive = tar::Archive::new(xcloom_core::tar_guard::TarHeaderGuard::new(bounded_gz));
    let mut unpacked: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: u64 = 0;

    for entry_res in archive
        .entries()
        .context("reading repro pack tar entries")?
    {
        let entry = entry_res.context("reading repro pack tar entry")?;
        if unpacked.len() >= MAX_REPRO_PACK_ENTRIES {
            bail!("repro pack exceeds maximum entry limit ({MAX_REPRO_PACK_ENTRIES})");
        }
        let etype = entry.header().entry_type();
        if etype != tar::EntryType::Regular {
            bail!(
                "refusing non-regular archive entry type {:?} in repro pack (only regular files are allowed)",
                etype
            );
        }
        // Inspect the raw path bytes before tar's own normalization so `./index.html` is caught.
        let raw_path_bytes = entry.path_bytes();
        let raw_rel = std::str::from_utf8(raw_path_bytes.as_ref())
            .context("repro pack archive entry path is not valid UTF-8")?;
        let rel = validate_archive_entry_path(raw_rel)?;

        let remaining = max_uncompressed_bytes.saturating_sub(total_uncompressed);
        let declared_size = entry.size();
        if declared_size > remaining {
            bail!(
                "repro pack decompressed size exceeds {} byte cap at entry '{}'",
                max_uncompressed_bytes,
                rel
            );
        }
        let mut buf = Vec::new();
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut buf)
            .with_context(|| format!("reading archive entry '{rel}'"))?;
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);
        if total_uncompressed > max_uncompressed_bytes {
            bail!(
                "repro pack decompressed size exceeds {} byte cap",
                max_uncompressed_bytes
            );
        }
        if unpacked.insert(rel.clone(), buf).is_some() {
            bail!("duplicate archive entry '{rel}' in repro pack");
        }
    }

    // Drain any trailing bytes from the bounded gzip stream so a trailing bomb past EOF is caught.
    // The bytes after the archive are not tar blocks: read them past the guard.
    let mut bounded_tail = archive.into_inner().into_inner();
    let mut sink = [0u8; 4096];
    loop {
        let n = bounded_tail
            .read(&mut sink)
            .context("verifying repro pack gzip stream")?;
        if n == 0 {
            break;
        }
    }
    if bounded_tail.limit() == 0 {
        bail!(
            "repro pack decompressed stream exceeds {} byte cap",
            max_uncompressed_bytes
        );
    }

    let manifest_raw = unpacked
        .get("manifest.json")
        .ok_or_else(|| anyhow::anyhow!("repro pack is missing manifest.json"))?;
    let manifest: UxReproPackManifest =
        serde_json::from_slice(manifest_raw).context("parsing repro pack manifest.json")?;
    if manifest.schema_version != UX_REPORT_SCHEMA_VERSION {
        bail!(
            "unsupported repro pack schema_version {} (expected {})",
            manifest.schema_version,
            UX_REPORT_SCHEMA_VERSION
        );
    }
    if manifest.format != UX_REPRO_PACK_FORMAT {
        bail!(
            "unexpected repro pack format '{}' (expected '{}')",
            manifest.format,
            UX_REPRO_PACK_FORMAT
        );
    }

    let mut listed_paths: BTreeSet<String> = BTreeSet::new();
    for entry in &manifest.files {
        let rel = validate_archive_entry_path(&entry.path)?;
        if rel == "manifest.json" {
            bail!("manifest.json must not list itself inside manifest.files");
        }
        if !listed_paths.insert(rel.clone()) {
            bail!("duplicate entry '{rel}' in manifest.json");
        }
        let actual = unpacked
            .get(&rel)
            .ok_or_else(|| anyhow::anyhow!("manifest entry '{rel}' is missing from archive"))?;
        if actual.len() as u64 != entry.bytes {
            bail!(
                "size mismatch for '{rel}': manifest says {} bytes, archive has {} bytes",
                entry.bytes,
                actual.len()
            );
        }
        let actual_sha = sha256_hex(actual);
        if actual_sha != entry.sha256 {
            bail!(
                "SHA-256 mismatch for '{rel}': expected {}, got {}",
                entry.sha256,
                actual_sha
            );
        }
    }

    // Bidirectional completeness check: reject any unlisted tar entry.
    for key in unpacked.keys() {
        if key != "manifest.json" && !listed_paths.contains(key) {
            bail!(
                "repro pack contains unlisted archive entry '{key}' not present in manifest.json"
            );
        }
    }

    // Cross-check manifest metadata against unpacked `ux-graph.json`.
    let graph_raw = unpacked
        .get("ux-graph.json")
        .ok_or_else(|| anyhow::anyhow!("repro pack is missing ux-graph.json"))?;
    let unpacked_graph: UxExploreGraph =
        serde_json::from_slice(graph_raw).context("parsing ux-graph.json inside repro pack")?;
    if manifest.nodes_count != unpacked_graph.nodes.len() {
        bail!(
            "manifest nodes_count ({}) does not match ux-graph.json ({})",
            manifest.nodes_count,
            unpacked_graph.nodes.len()
        );
    }
    if manifest.edges_count != unpacked_graph.edges.len() {
        bail!(
            "manifest edges_count ({}) does not match ux-graph.json ({})",
            manifest.edges_count,
            unpacked_graph.edges.len()
        );
    }
    let expected_findings = effective_findings_count(&unpacked_graph);
    if manifest.findings_count != expected_findings {
        bail!(
            "manifest findings_count ({}) does not match ux-graph.json ({})",
            manifest.findings_count,
            expected_findings
        );
    }
    if manifest.verdict != unpacked_graph.verdict {
        bail!(
            "manifest verdict '{}' does not match ux-graph.json '{}'",
            manifest.verdict,
            unpacked_graph.verdict
        );
    }
    if manifest.bundle_id != unpacked_graph.bundle_id {
        bail!(
            "manifest bundle_id '{}' does not match ux-graph.json '{}'",
            manifest.bundle_id,
            unpacked_graph.bundle_id
        );
    }

    Ok(manifest)
}

/// Verify a UX repro pack archive's structure, path safety, gzip/tar caps, bidirectional manifest
/// completeness, per-entry SHA-256 checksums, and consistency with unpacked `ux-graph.json`.
pub fn verify_ux_repro_pack(path: &Path) -> Result<UxReproPackManifest> {
    verify_ux_repro_pack_with_caps(
        path,
        MAX_REPRO_PACK_COMPRESSED_BYTES,
        MAX_REPRO_PACK_UNCOMPRESSED_BYTES,
    )
}

/// Verify a UX repro pack archive and return a structured [`UxVerifyPackResult`] for CLI and MCP.
pub fn verify_ux_repro_pack_result(path: &Path) -> Result<UxVerifyPackResult> {
    let manifest = verify_ux_repro_pack(path)?;
    let canon_pack = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Ok(UxVerifyPackResult {
        schema_version: UX_REPORT_SCHEMA_VERSION,
        ok: true,
        valid: true,
        pack_path: canon_pack,
        format: manifest.format.clone(),
        bundle_id: manifest.bundle_id.clone(),
        device_name: manifest.device_name.clone(),
        verdict: manifest.verdict.clone(),
        nodes_count: manifest.nodes_count,
        edges_count: manifest.edges_count,
        findings_count: manifest.findings_count,
        replay_flows_count: manifest.replay_flows_count,
        files_verified: manifest.files.len(),
        missing_assets: manifest.missing_assets.clone(),
        manifest,
    })
}
