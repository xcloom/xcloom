//! Bounded-memory parallel `.ipa` / `.zip` writer on top of the `zip` crate.
//!
//! Files up to 32 MiB are read and compressed on all cores in waves of at most 64 MiB of input
//! (`zip::write::ZipFileBuilder`), then appended in tree order with
//! `ZipWriter::add_prepared_file`. Larger files are streamed through `ZipWriter::start_file` with
//! 1 MiB buffers, so peak memory is one wave plus its compressed output whatever the file sizes.
//! MD5 and SHA-256 of the finished archive are computed afterwards, in parallel, from the file.

use anyhow::{Context, Result};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use md5::Md5;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zip::write::{PreparedZipFile, SimpleFileOptions};
use zip::{CompressionMethod, DateTime, System, ZipWriter};

/// Maximum uncompressed input bytes buffered concurrently per parallel compression wave (64 MiB),
/// bounding peak RSS on multi-GB game / on-device LLM IPAs without sacrificing multi-core throughput.
const MAX_WAVE_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_WAVE_ENTRIES: usize = 2048;
/// Files larger than this never enter a parallel wave: they are streamed into the archive through
/// fixed 1 MiB buffers, so peak RSS stays at "one wave (<= 64 MiB raw + its compressed output)" no
/// matter how large a single file is.
const STREAM_FILE_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024;
const STREAM_BUF_BYTES: usize = 1024 * 1024;
const OUTPUT_BUF_BYTES: usize = 4 * 1024 * 1024;
/// Stored wave files at least this large are written from their read buffer through
/// `ZipWriter::start_file` (CRC computed while writing, local header patched by one seek)
/// instead of being copied into a `PreparedZipFile`. Smaller ones are not worth the seeks.
const STORE_IN_PLACE_MIN_BYTES: usize = 1024 * 1024;
const DEFLATE_LEVEL: i64 = 4;
/// Every entry is stamped 2026-01-01 00:00 (MS-DOS date and time) so equal inputs give equal bytes.
const ENTRY_DOS_DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;
const ENTRY_DOS_TIME: u16 = 0;
const SYMLINK_MODE: u32 = 0o120777;
/// MS-DOS directory bit, set next to the Unix mode on directory entries.
const DOS_DIRECTORY_ATTR: u32 = 0x10;
/// AppleDouble header magic (`._name` resource-fork sidecars).
const APPLE_DOUBLE_MAGIC: [u8; 4] = [0x00, 0x05, 0x16, 0x07];

#[derive(Debug, Clone, Copy, Default)]
pub struct PackZipOptions {
    /// Tests only: entries whose uncompressed size reaches this many bytes get ZIP64 local and
    /// central extra fields, and the archive gets a ZIP64 end record and locator, so the ZIP64
    /// paths run on KB-sized inputs. Without it ZIP64 is used where the format requires it.
    pub zip64_threshold_override: Option<u64>,
    pub max_wave_uncompressed_bytes: Option<u64>,
    pub max_wave_entries: Option<usize>,
    /// Override for the size above which a file is streamed instead of read whole (tests).
    pub stream_threshold_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PackedZipInfo {
    pub ipa_bytes: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
    pub entries_count: usize,
}

enum RawEntryKind {
    Directory,
    File(PathBuf),
    Symlink(PathBuf),
}

struct DiscoveredEntry {
    zip_name: String,
    unix_mode: u32,
    approx_bytes: u64,
    kind: RawEntryKind,
}

/// One wave member, ready to append in tree order.
enum ReadyEntry {
    Directory {
        zip_name: String,
        unix_mode: u32,
    },
    Symlink {
        zip_name: String,
        target: String,
    },
    File(PreparedZipFile),
    /// A large stored file keeps the buffer it was read into; a `PreparedZipFile` would copy it.
    StoredInPlace {
        zip_name: String,
        unix_mode: u32,
        raw: Vec<u8>,
    },
}

fn collect_tree(base: &Path, current: &Path, out: &mut Vec<DiscoveredEntry>) -> Result<()> {
    let meta =
        fs::symlink_metadata(current).with_context(|| format!("stat {}", current.display()))?;
    let rel = current
        .strip_prefix(base)?
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");

    #[cfg(unix)]
    let raw_mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let raw_mode = if meta.is_dir() {
        0o040755u32
    } else {
        0o100644u32
    };

    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(current)?;
        out.push(DiscoveredEntry {
            zip_name: rel,
            unix_mode: SYMLINK_MODE,
            approx_bytes: 64,
            kind: RawEntryKind::Symlink(target),
        });
        return Ok(());
    }
    if ft.is_dir() {
        out.push(DiscoveredEntry {
            zip_name: format!("{rel}/"),
            unix_mode: 0o040755 | (raw_mode & 0o777),
            approx_bytes: 0,
            kind: RawEntryKind::Directory,
        });
        let mut children: Vec<PathBuf> = fs::read_dir(current)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| !is_finder_metadata_file(p))
            .collect();
        children.sort();
        for child in children {
            collect_tree(base, &child, out)?;
        }
    } else {
        let perm = if (raw_mode & 0o111) != 0 {
            0o100755
        } else {
            0o100644
        };
        out.push(DiscoveredEntry {
            zip_name: rel,
            unix_mode: perm,
            approx_bytes: meta.len(),
            kind: RawEntryKind::File(current.to_path_buf()),
        });
    }
    Ok(())
}

/// `.DS_Store`, or a regular `._*` file that really is an AppleDouble sidecar (magic
/// `0x00051607`). A bundle resource that merely starts with `._` is packed like any other file.
fn is_finder_metadata_file(p: &Path) -> bool {
    let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let Ok(m) = fs::symlink_metadata(p) else {
        return false;
    };
    if !m.file_type().is_file() {
        return false;
    }
    if n == ".DS_Store" {
        return true;
    }
    if !n.starts_with("._") {
        return false;
    }
    let mut magic = [0u8; 4];
    File::open(p)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map(|_| magic == APPLE_DOUBLE_MAGIC)
        .unwrap_or(false)
}

fn is_precompressed_ext(zip_name: &str) -> bool {
    let Some((_, ext)) = zip_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "heic"
            | "avif"
            | "gif"
            | "mp4"
            | "mov"
            | "m4a"
            | "aac"
            | "mp3"
            | "opus"
            | "zip"
            | "gz"
            | "zst"
            | "br"
            | "xz"
    )
}

fn is_incompressible_large_blob(raw: &[u8]) -> bool {
    if raw.len() < 65_536 {
        return false;
    }
    let start = raw.len() / 3;
    is_incompressible_sample(&raw[start..start + 16_384])
}

fn is_incompressible_sample(sample: &[u8]) -> bool {
    let mut enc = DeflateEncoder::new(Vec::with_capacity(16_400), Compression::new(1));
    if enc.write_all(sample).is_err() {
        return false;
    }
    match enc.finish() {
        Ok(out) => out.len() * 100 >= sample.len() * 96,
        Err(_) => false,
    }
}

/// Shared per-archive entry settings.
#[derive(Clone, Copy)]
struct EntryStyle {
    mtime: DateTime,
    zip64_threshold_override: Option<u64>,
}

impl EntryStyle {
    fn options(&self, external_attr: u32, len: u64) -> SimpleFileOptions {
        SimpleFileOptions::default()
            .system(System::Unix)
            .last_modified_time(self.mtime)
            .external_attributes(external_attr)
            .large_file(self.needs_zip64(len))
    }

    fn stored(&self, unix_mode: u32, len: u64) -> SimpleFileOptions {
        self.options(unix_mode << 16, len)
            .compression_method(CompressionMethod::Stored)
    }

    fn deflated(&self, unix_mode: u32, len: u64) -> SimpleFileOptions {
        self.options(unix_mode << 16, len)
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(DEFLATE_LEVEL))
    }

    /// ZIP64 sizes must be chosen before the entry is written. Deflate can grow incompressible
    /// input by a few bytes per 16 KiB block, so leave room for that below the 4 GiB limit.
    fn needs_zip64(&self, len: u64) -> bool {
        match self.zip64_threshold_override {
            Some(threshold) => len >= threshold,
            None => len.saturating_add(len / 8192 + 1024) >= zip::ZIP64_BYTES_THR,
        }
    }
}

/// Read and compress one wave member. Small, precompressed (by extension) and incompressible
/// (by a 16 KiB sample) files are stored; others are deflated unless that does not shrink them.
fn prepare_one(entry: DiscoveredEntry, style: EntryStyle) -> Result<ReadyEntry> {
    let path = match entry.kind {
        RawEntryKind::Directory => {
            return Ok(ReadyEntry::Directory {
                zip_name: entry.zip_name,
                unix_mode: entry.unix_mode,
            })
        }
        RawEntryKind::Symlink(target) => {
            return Ok(ReadyEntry::Symlink {
                zip_name: entry.zip_name,
                target: target.to_string_lossy().into_owned(),
            })
        }
        RawEntryKind::File(path) => path,
    };
    let raw = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let len = raw.len() as u64;
    let name = entry.zip_name.as_str();
    let store = raw.len() < 64 || is_precompressed_ext(name) || is_incompressible_large_blob(&raw);
    if !store {
        let deflated = PreparedZipFile::from_data(name, style.deflated(entry.unix_mode, len), &raw)
            .with_context(|| format!("compressing {}", path.display()))?;
        if deflated.compressed_size() < len {
            return Ok(ReadyEntry::File(deflated));
        }
    }
    if raw.len() >= STORE_IN_PLACE_MIN_BYTES {
        return Ok(ReadyEntry::StoredInPlace {
            zip_name: entry.zip_name,
            unix_mode: entry.unix_mode,
            raw,
        });
    }
    let stored = PreparedZipFile::from_data(name, style.stored(entry.unix_mode, len), &raw)
        .with_context(|| format!("packing {}", path.display()))?;
    Ok(ReadyEntry::File(stored))
}

fn append_ready<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    entry: ReadyEntry,
    style: EntryStyle,
) -> Result<()> {
    match entry {
        ReadyEntry::Directory {
            zip_name,
            unix_mode,
        } => zip.add_directory(
            zip_name,
            style.options((unix_mode << 16) | DOS_DIRECTORY_ATTR, 0),
        )?,
        ReadyEntry::Symlink { zip_name, target } => {
            zip.add_symlink(zip_name, target, style.options(SYMLINK_MODE << 16, 0))?
        }
        ReadyEntry::File(prepared) => zip.add_prepared_file(prepared)?,
        ReadyEntry::StoredInPlace {
            zip_name,
            unix_mode,
            raw,
        } => {
            zip.start_file(zip_name, style.stored(unix_mode, raw.len() as u64))?;
            zip.write_all(&raw)?;
        }
    }
    Ok(())
}

/// Stream one large file into the archive through fixed buffers; the `zip` crate deflates it on
/// the fly and patches the local header once the CRC and sizes are known.
fn stream_one<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    entry: DiscoveredEntry,
    style: EntryStyle,
) -> Result<()> {
    let RawEntryKind::File(path) = &entry.kind else {
        anyhow::bail!("only regular files are streamed");
    };
    let mut src = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let len = src.metadata()?.len();

    let mut store = is_precompressed_ext(&entry.zip_name) || len < 64;
    if !store && len >= 65_536 {
        let mut sample = vec![0u8; 16_384];
        src.seek(SeekFrom::Start(len / 3))?;
        src.read_exact(&mut sample)?;
        store = is_incompressible_sample(&sample);
        src.seek(SeekFrom::Start(0))?;
    }
    let options = if store {
        style.stored(entry.unix_mode, len)
    } else {
        style.deflated(entry.unix_mode, len)
    };
    zip.start_file(entry.zip_name.as_str(), options)?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, src);
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut left = len;
    while left > 0 {
        let want = (left as usize).min(buf.len());
        reader
            .read_exact(&mut buf[..want])
            .with_context(|| format!("{} changed size while packing", path.display()))?;
        zip.write_all(&buf[..want])?;
        left -= want as u64;
    }
    Ok(())
}

/// Tracks the write position so the `zip` crate's frequent `stream_position()` calls do not
/// flush the output buffer; real seeks pass through to the buffered file.
struct PositionedWriter {
    inner: BufWriter<File>,
    pos: u64,
}

impl Write for PositionedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for PositionedWriter {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        if to == SeekFrom::Current(0) {
            return Ok(self.pos);
        }
        self.pos = self.inner.seek(to)?;
        Ok(self.pos)
    }

    fn stream_position(&mut self) -> std::io::Result<u64> {
        Ok(self.pos)
    }
}

fn hash_file<D: Digest>(path: &Path) -> Result<(u64, String)> {
    let mut f = File::open(path).with_context(|| format!("hashing {}", path.display()))?;
    let mut hasher = D::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    Ok((len, hex::encode(hasher.finalize())))
}

/// Bounded-memory multi-threaded parallel Deflate ZIP/ZIP64 builder for `.ipa` & `.zip` bundles.
/// Processes files up to 32 MiB in parallel waves of at most 64 MiB raw input across all CPU cores
/// (peak RSS ~ one wave plus its compressed output); larger files are streamed with 1 MiB buffers.
/// Only real Finder metadata is skipped: `.DS_Store` and `._*` files carrying the AppleDouble magic.
pub fn pack_directory_to_ipa_zip(
    staging_root: &Path,
    top_dirs: &[&str],
    out_ipa: &Path,
) -> Result<PackedZipInfo> {
    pack_directory_to_ipa_zip_with_options(
        staging_root,
        top_dirs,
        out_ipa,
        &PackZipOptions::default(),
    )
}

enum Wave {
    Parallel(Vec<DiscoveredEntry>),
    Streamed(DiscoveredEntry),
}

/// Bounded-memory multi-threaded parallel Deflate ZIP/ZIP64 builder with configurable [`PackZipOptions`].
pub fn pack_directory_to_ipa_zip_with_options(
    staging_root: &Path,
    top_dirs: &[&str],
    out_ipa: &Path,
    opts: &PackZipOptions,
) -> Result<PackedZipInfo> {
    let mut discovered = Vec::new();
    for top in top_dirs {
        let dir = staging_root.join(top);
        if dir.exists() {
            collect_tree(staging_root, &dir, &mut discovered)?;
        }
    }

    let wave_byte_cap = opts
        .max_wave_uncompressed_bytes
        .unwrap_or(MAX_WAVE_UNCOMPRESSED_BYTES)
        .max(1);
    let wave_entry_cap = opts.max_wave_entries.unwrap_or(MAX_WAVE_ENTRIES).max(1);
    let stream_thresh = opts
        .stream_threshold_bytes
        .unwrap_or(STREAM_FILE_THRESHOLD_BYTES)
        .min(wave_byte_cap);

    let total_count = discovered.len();
    let mut waves: Vec<Wave> = Vec::new();
    let mut cur_wave: Vec<DiscoveredEntry> = Vec::new();
    let mut cur_bytes: u64 = 0;

    for item in discovered {
        if matches!(item.kind, RawEntryKind::File(_)) && item.approx_bytes > stream_thresh {
            if !cur_wave.is_empty() {
                waves.push(Wave::Parallel(std::mem::take(&mut cur_wave)));
                cur_bytes = 0;
            }
            waves.push(Wave::Streamed(item));
            continue;
        }
        if !cur_wave.is_empty()
            && (cur_bytes.saturating_add(item.approx_bytes) > wave_byte_cap
                || cur_wave.len() >= wave_entry_cap)
        {
            waves.push(Wave::Parallel(std::mem::take(&mut cur_wave)));
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(item.approx_bytes);
        cur_wave.push(item);
    }
    if !cur_wave.is_empty() {
        waves.push(Wave::Parallel(cur_wave));
    }

    if let Some(parent) = out_ipa.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let file = File::create(out_ipa).with_context(|| format!("creating {}", out_ipa.display()))?;
    let mut zip = ZipWriter::new(PositionedWriter {
        inner: BufWriter::with_capacity(OUTPUT_BUF_BYTES, file),
        pos: 0,
    });
    let style = EntryStyle {
        mtime: DateTime::try_from_msdos(ENTRY_DOS_DATE, ENTRY_DOS_TIME)
            .map_err(|e| anyhow::anyhow!("entry timestamp: {e}"))?,
        zip64_threshold_override: opts.zip64_threshold_override,
    };
    if opts.zip64_threshold_override.is_some() {
        // An empty extensible data sector makes the writer emit the ZIP64 end record.
        zip.set_raw_zip64_extensible_data_sector(Box::default());
    }

    for wave in waves {
        match wave {
            Wave::Streamed(item) => stream_one(&mut zip, item, style)?,
            Wave::Parallel(items) => {
                let ready: Vec<ReadyEntry> = items
                    .into_par_iter()
                    .map(|e| prepare_one(e, style))
                    .collect::<Result<_>>()?;
                for entry in ready {
                    append_ready(&mut zip, entry, style)?;
                }
            }
        }
    }

    let out = zip.finish()?;
    out.inner
        .into_inner()
        .map_err(|e| anyhow::anyhow!("flushing {}: {}", out_ipa.display(), e.error()))?;

    let (md5, sha256) = rayon::join(
        || hash_file::<Md5>(out_ipa),
        || hash_file::<Sha256>(out_ipa),
    );
    let (ipa_bytes, md5_hex) = md5?;
    let (_, sha256_hex) = sha256?;
    Ok(PackedZipInfo {
        ipa_bytes,
        md5_hex,
        sha256_hex,
        entries_count: total_count,
    })
}

#[cfg(test)]
#[path = "zip_parallel_tests.rs"]
mod tests;
