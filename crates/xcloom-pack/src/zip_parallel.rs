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
mod tests {
    use super::*;

    #[test]
    fn parallel_zip_roundtrips_with_inline_hashes_and_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload").join("Demo.app");
        fs::create_dir_all(&app).unwrap();

        let bin_path = app.join("Demo");
        let bin_bytes = b"\xcf\xfa\xed\xfe".repeat(1024);
        fs::write(&bin_path, &bin_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let tiny_path = app.join("PkgInfo");
        fs::write(&tiny_path, b"APPL????").unwrap();

        let out_ipa = tmp.path().join("Demo.ipa");
        let info = pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
        let raw_ipa = fs::read(&out_ipa).unwrap();

        assert_eq!(info.ipa_bytes, raw_ipa.len() as u64);
        assert_eq!(info.md5_hex, hex::encode(Md5::digest(&raw_ipa)));
        assert_eq!(info.sha256_hex, hex::encode(Sha256::digest(&raw_ipa)));
    }

    #[test]
    fn zip64_forced_threshold_emits_64bit_headers_eocd64_and_passes_unzip_t() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Z64.app");
        fs::create_dir_all(&app).unwrap();

        let tiny = b"APPL????".to_vec();
        let compressible = br#"{"key":"zip64-test-payload-repeated"}"#.repeat(20); // 740 B (> 128 threshold)
        let stored_png = vec![0xab_u8; 320]; // .png stored, 320 B (> 128 threshold)
        fs::write(app.join("PkgInfo"), &tiny).unwrap();
        fs::write(app.join("config.json"), &compressible).unwrap();
        fs::write(app.join("icon.png"), &stored_png).unwrap();

        let out_ipa = tmp.path().join("Z64.ipa");
        let info = pack_directory_to_ipa_zip_with_options(
            &stage,
            &["Payload"],
            &out_ipa,
            &PackZipOptions {
                zip64_threshold_override: Some(128),
                max_wave_uncompressed_bytes: None,
                max_wave_entries: None,
                stream_threshold_bytes: None,
            },
        )
        .unwrap();

        let raw = fs::read(&out_ipa).unwrap();
        assert_eq!(info.ipa_bytes, raw.len() as u64);
        // Verify ZIP64 EOCD (`0x06064b50`) and ZIP64 EOCD Locator (`0x07064b50`) signatures exist
        assert!(
            raw.windows(4).any(|w| w == 0x0606_4b50u32.to_le_bytes()),
            "missing ZIP64 EOCD signature 0x06064b50"
        );
        assert!(
            raw.windows(4).any(|w| w == 0x0706_4b50u32.to_le_bytes()),
            "missing ZIP64 EOCD Locator signature 0x07064b50"
        );
        // Every entry at or above the threshold carries a 16-byte `0x0001` ZIP64 extra field
        // (uncompressed size, compressed size) in its local header and again in its central
        // record, whose 32-bit size fields hold the 0xffff_ffff sentinel. Offsets stay below
        // 4 GiB, so the central field has no offset (APPNOTE 4.5.3: only marked values).
        let zip64_extra = |uncompressed: u64, compressed: u64| {
            let mut f = vec![0x01, 0x00, 16, 0x00];
            f.extend_from_slice(&uncompressed.to_le_bytes());
            f.extend_from_slice(&compressed.to_le_bytes());
            f
        };
        let count = |needle: &[u8]| raw.windows(needle.len()).filter(|w| *w == needle).count();
        let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
        let entries = zr.entries().to_vec();
        for name in ["config.json", "icon.png"] {
            let e = entries.iter().find(|e| e.name.ends_with(name)).unwrap();
            assert_eq!(
                count(&zip64_extra(e.uncompressed_size, e.compressed_size)),
                2,
                "{name}: ZIP64 extra field must appear in the local and the central header"
            );
            let sentinel_sizes = [e.crc32.to_le_bytes(), [0xff; 4], [0xff; 4]].concat();
            assert!(
                count(&sentinel_sizes) >= 2,
                "{name}: local and central size fields must hold the ZIP64 sentinel"
            );
        }
        let pkg = entries
            .iter()
            .find(|e| e.name.ends_with("PkgInfo"))
            .unwrap();
        assert_eq!(
            count(&zip64_extra(pkg.uncompressed_size, pkg.compressed_size)),
            0,
            "entries below the threshold stay ZIP32"
        );

        // Verify `ZipArchiveReader` roundtrips every entry cleanly
        let cfg_meta = entries
            .iter()
            .find(|e| e.name == "Payload/Z64.app/config.json")
            .unwrap();
        assert_eq!(zr.read_member_bytes(cfg_meta).unwrap(), compressible);
        let png_meta = entries
            .iter()
            .find(|e| e.name == "Payload/Z64.app/icon.png")
            .unwrap();
        assert_eq!(png_meta.method, 0);
        assert_eq!(zr.read_member_bytes(png_meta).unwrap(), stored_png);
        let pkg_meta = entries
            .iter()
            .find(|e| e.name == "Payload/Z64.app/PkgInfo")
            .unwrap();
        assert_eq!(zr.read_member_bytes(pkg_meta).unwrap(), tiny);

        // Verify `/usr/bin/unzip -t` compatibility on macOS!
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/usr/bin/unzip")
                .arg("-t")
                .arg(&out_ipa)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "/usr/bin/unzip -t failed on forced-ZIP64 archive:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn zip_wave_splitting_by_entry_count_and_byte_cap_is_byte_identical() {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Waves.app");
        fs::create_dir_all(&app).unwrap();
        for i in 0..6 {
            let content = format!("wave-item-{i}-{}", "abcd".repeat(40));
            fs::write(app.join(format!("f{i}.txt")), content.as_bytes()).unwrap();
        }

        let ipa_default = tmp.path().join("default.ipa");
        let ipa_entry_waves = tmp.path().join("entry_waves.ipa");
        let ipa_byte_waves = tmp.path().join("byte_waves.ipa");

        let r0 = pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa_default).unwrap();
        let r1 = pack_directory_to_ipa_zip_with_options(
            &stage,
            &["Payload"],
            &ipa_entry_waves,
            &PackZipOptions {
                zip64_threshold_override: None,
                max_wave_uncompressed_bytes: None,
                max_wave_entries: Some(2),
                stream_threshold_bytes: None,
            },
        )
        .unwrap();
        let r2 = pack_directory_to_ipa_zip_with_options(
            &stage,
            &["Payload"],
            &ipa_byte_waves,
            &PackZipOptions {
                zip64_threshold_override: None,
                max_wave_uncompressed_bytes: Some(128),
                max_wave_entries: None,
                stream_threshold_bytes: None,
            },
        )
        .unwrap();

        assert_eq!(r0.sha256_hex, r1.sha256_hex);
        assert_eq!(r0.sha256_hex, r2.sha256_hex);
        assert_eq!(r0.md5_hex, r1.md5_hex);
        assert_eq!(
            fs::read(&ipa_default).unwrap(),
            fs::read(&ipa_byte_waves).unwrap()
        );
    }

    #[test]
    #[cfg(unix)]
    fn zip_preserves_symlinks_and_normalizes_unix_exec_vs_regular_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let fw = stage.join("Payload/App.app/Frameworks/Foo.framework/Versions/A");
        fs::create_dir_all(&fw).unwrap();
        let exec_p = fw.join("Foo");
        fs::write(&exec_p, b"binary-payload-1234567890".repeat(4)).unwrap();
        fs::set_permissions(&exec_p, fs::Permissions::from_mode(0o755)).unwrap();
        let data_p = fw.join("data.txt");
        fs::write(&data_p, b"readonly").unwrap();
        fs::set_permissions(&data_p, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(
            "A",
            stage.join("Payload/App.app/Frameworks/Foo.framework/Versions/Current"),
        )
        .unwrap();

        let out_ipa = tmp.path().join("SymPerm.ipa");
        pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();

        let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
        let entries = zr.entries().to_vec();
        let sym_e = entries
            .iter()
            .find(|e| e.name.ends_with("Versions/Current"))
            .unwrap();
        assert!(sym_e.is_symlink());
        assert_eq!(zr.read_member_bytes(sym_e).unwrap(), b"A");

        let exec_e = entries
            .iter()
            .find(|e| e.name.ends_with("Versions/A/Foo"))
            .unwrap();
        assert_eq!(exec_e.external_attr >> 16, 0o100755);

        let data_e = entries
            .iter()
            .find(|e| e.name.ends_with("Versions/A/data.txt"))
            .unwrap();
        assert_eq!(data_e.external_attr >> 16, 0o100644);
    }

    #[test]
    fn zip_stores_precompressed_extensions_and_tiny_files_without_deflate() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Media.app");
        fs::create_dir_all(&app).unwrap();
        // Compressible repeating payload, yet stored when extension is precompressed
        let rep = vec![b'A'; 512];
        fs::write(app.join("photo.heic"), &rep).unwrap();
        fs::write(app.join("clip.mp4"), &rep).unwrap();
        fs::write(app.join("archive.zst"), &rep).unwrap();
        fs::write(app.join("tiny.json"), b"{\"a\":1}").unwrap(); // < 64 B -> stored
        fs::write(app.join("large.json"), &rep).unwrap(); // >= 64 B -> deflated

        let out_ipa = tmp.path().join("Media.ipa");
        pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
        let zr = ZipArchiveReader::open(&out_ipa).unwrap();
        for name in ["photo.heic", "clip.mp4", "archive.zst", "tiny.json"] {
            let e = zr
                .entries()
                .iter()
                .find(|e| e.name.ends_with(name))
                .unwrap();
            assert_eq!(e.method, 0, "{name} should be Stored (method 0)");
        }
        let def_e = zr
            .entries()
            .iter()
            .find(|e| e.name.ends_with("large.json"))
            .unwrap();
        assert_eq!(def_e.method, 8, "large.json should be Deflated (method 8)");
    }

    #[test]
    fn zip_skips_deflate_on_incompressible_64kib_high_entropy_blob() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Weights.app");
        fs::create_dir_all(&app).unwrap();

        // Deterministic xorshift64 stream (68 KiB >= 65,536 threshold, incompressible)
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut blob = Vec::with_capacity(69_632);
        for _ in 0..(69_632 / 8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            blob.extend_from_slice(&s.to_le_bytes());
        }
        assert!(is_incompressible_large_blob(&blob));
        fs::write(app.join("weights.bin"), &blob).unwrap();

        let out_ipa = tmp.path().join("Weights.ipa");
        pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
        let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
        let e = zr
            .entries()
            .iter()
            .find(|e| e.name.ends_with("weights.bin"))
            .unwrap()
            .clone();
        assert_eq!(
            e.method, 0,
            "incompressible >64KiB blob must bypass full deflate"
        );
        assert_eq!(zr.read_member_bytes(&e).unwrap(), blob);
    }

    #[test]
    fn zip_excludes_ds_store_and_appledouble_sidecars_and_handles_utf8_names() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Clean.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join(".DS_Store"), b"junk").unwrap();
        fs::write(app.join("._Info.plist"), b"\x00\x05\x16\x07junk").unwrap();
        fs::write(app.join("日本語.json"), br#"{"lang":"ja"}"#).unwrap();

        let out_ipa = tmp.path().join("Clean.ipa");
        pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
        let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
        let names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
        assert!(!names.iter().any(|n| n.contains(".DS_Store")));
        assert!(!names.iter().any(|n| n.contains("._Info.plist")));
        let utf_e = zr
            .entries()
            .iter()
            .find(|e| e.name == "Payload/Clean.app/日本語.json")
            .unwrap()
            .clone();
        assert_eq!(zr.read_member_bytes(&utf_e).unwrap(), br#"{"lang":"ja"}"#);
    }

    #[test]
    fn zip_empty_or_missing_top_dirs_produces_valid_empty_archive() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let out_ipa = tmp.path().join("Empty.ipa");
        let info = pack_directory_to_ipa_zip(tmp.path(), &["NonExistent"], &out_ipa).unwrap();
        assert_eq!(info.entries_count, 0);
        assert_eq!(info.ipa_bytes, 22);
        let zr = ZipArchiveReader::open(&out_ipa).unwrap();
        assert!(zr.entries().is_empty());
    }

    #[test]
    fn zip_keeps_dot_underscore_resources_and_drops_only_real_appledouble_sidecars() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Dots.app");
        fs::create_dir_all(app.join("._Themes")).unwrap();
        fs::write(app.join("._config.json"), br#"{"env":"prod"}"#).unwrap();
        fs::write(app.join("._Themes/dark.json"), b"{}").unwrap();
        fs::write(app.join("._icon.png"), b"\x00\x05\x16\x07sidecar").unwrap();
        fs::write(app.join("._"), b"x").unwrap();

        let out_ipa = tmp.path().join("Dots.ipa");
        pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
        let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
        let names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
        for kept in [
            "Payload/Dots.app/._config.json",
            "Payload/Dots.app/._Themes/",
            "Payload/Dots.app/._Themes/dark.json",
            "Payload/Dots.app/._",
        ] {
            assert!(
                names.iter().any(|n| n == kept),
                "{kept} missing from {names:?}"
            );
        }
        assert!(!names.iter().any(|n| n.ends_with("._icon.png")));
        let cfg = zr
            .entries()
            .iter()
            .find(|e| e.name.ends_with("._config.json"))
            .unwrap()
            .clone();
        assert_eq!(zr.read_member_bytes(&cfg).unwrap(), br#"{"env":"prod"}"#);
    }

    #[test]
    fn zip_streams_large_files_byte_identical_to_in_memory_path_and_passes_unzip() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Big.app");
        fs::create_dir_all(&app).unwrap();
        let text = b"let value = compute(42) // streaming deflate\n".repeat(6_000); // ~270 KB
        let mut s = 0x2545_f491_4f6c_dd1du64;
        let mut noise = Vec::with_capacity(160_000);
        while noise.len() < 160_000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            noise.extend_from_slice(&s.to_le_bytes());
        }
        fs::write(app.join("Main.swift.txt"), &text).unwrap();
        fs::write(app.join("weights.bin"), &noise).unwrap();
        fs::write(app.join("photo.png"), vec![7u8; 90_000]).unwrap();
        fs::write(app.join("small.json"), b"{\"k\":1}").unwrap();

        let in_mem = tmp.path().join("mem.ipa");
        let streamed = tmp.path().join("stream.ipa");
        let a = pack_directory_to_ipa_zip(&stage, &["Payload"], &in_mem).unwrap();
        let b = pack_directory_to_ipa_zip_with_options(
            &stage,
            &["Payload"],
            &streamed,
            &PackZipOptions {
                stream_threshold_bytes: Some(1024),
                ..PackZipOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            a.sha256_hex, b.sha256_hex,
            "streamed archive must be byte-identical"
        );
        assert_eq!(fs::read(&in_mem).unwrap(), fs::read(&streamed).unwrap());

        let mut zr = ZipArchiveReader::open(&streamed).unwrap();
        let entries = zr.entries().to_vec();
        let get = |name: &str| {
            entries
                .iter()
                .find(|e| e.name.ends_with(name))
                .unwrap()
                .clone()
        };
        assert_eq!(get("Main.swift.txt").method, 8);
        assert_eq!(get("weights.bin").method, 0);
        assert_eq!(get("photo.png").method, 0);
        assert_eq!(zr.read_member_bytes(&get("Main.swift.txt")).unwrap(), text);
        assert_eq!(zr.read_member_bytes(&get("weights.bin")).unwrap(), noise);

        // Apple's unzip as the referee for the streamed (temp-file) path, ZIP64 forced too.
        #[cfg(target_os = "macos")]
        {
            let z64 = tmp.path().join("stream64.ipa");
            pack_directory_to_ipa_zip_with_options(
                &stage,
                &["Payload"],
                &z64,
                &PackZipOptions {
                    stream_threshold_bytes: Some(1024),
                    zip64_threshold_override: Some(4096),
                    ..PackZipOptions::default()
                },
            )
            .unwrap();
            for ipa in [&streamed, &z64] {
                let out = std::process::Command::new("/usr/bin/unzip")
                    .arg("-t")
                    .arg(ipa)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "unzip -t failed: {}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn zip_large_stored_wave_files_skip_the_copy_and_match_the_streamed_bytes() {
        use xcloom_core::zip_read::ZipArchiveReader;

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let app = stage.join("Payload/Stored.app");
        fs::create_dir_all(&app).unwrap();
        let mut s = 0x0123_4567_89ab_cdefu64;
        let mut noise = Vec::with_capacity(STORE_IN_PLACE_MIN_BYTES + 4096);
        while noise.len() < STORE_IN_PLACE_MIN_BYTES + 4096 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            noise.extend_from_slice(&s.to_le_bytes());
        }
        let png = vec![9u8; STORE_IN_PLACE_MIN_BYTES];
        fs::write(app.join("weights.bin"), &noise).unwrap();
        fs::write(app.join("art.png"), &png).unwrap();
        fs::write(
            app.join("Info.plist"),
            b"<plist version=\"1.0\"><dict/></plist>",
        )
        .unwrap();

        // Default: both big files ride a parallel wave and are written in place.
        let waved = tmp.path().join("waved.ipa");
        let a = pack_directory_to_ipa_zip(&stage, &["Payload"], &waved).unwrap();
        // Streamed: both big files go through `stream_one` instead.
        let streamed = tmp.path().join("streamed.ipa");
        let b = pack_directory_to_ipa_zip_with_options(
            &stage,
            &["Payload"],
            &streamed,
            &PackZipOptions {
                stream_threshold_bytes: Some(4096),
                ..PackZipOptions::default()
            },
        )
        .unwrap();
        assert_eq!(a.sha256_hex, b.sha256_hex);
        assert_eq!(fs::read(&waved).unwrap(), fs::read(&streamed).unwrap());

        let mut zr = ZipArchiveReader::open(&waved).unwrap();
        let entries = zr.entries().to_vec();
        for (name, body) in [("weights.bin", &noise), ("art.png", &png)] {
            let e = entries.iter().find(|e| e.name.ends_with(name)).unwrap();
            assert_eq!(e.method, 0, "{name} must be stored");
            assert_eq!(e.crc32, crc32fast::hash(body));
            let mut out = Vec::new();
            zr.copy_member_verified(e, &mut out).unwrap();
            assert_eq!(&out, body);
        }
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;
        use xcloom_core::zip_read::ZipArchiveReader;

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 32,
                max_shrink_iters: 64,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn proptest_parallel_zip_wave_and_zip64_threshold_roundtrip(
                files in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=1024), 1..=6),
                wave_entries in 1usize..=4,
                wave_bytes in 64u64..=1024,
                use_z64 in any::<bool>(),
                z64_thresh in 64u64..=512,
            ) {
                let tmp = tempfile::tempdir().unwrap();
                let stage = tmp.path().join("stage");
                let app = stage.join("Payload/Fuzz.app");
                fs::create_dir_all(&app).unwrap();
                for (i, data) in files.iter().enumerate() {
                    let ext = if i % 3 == 0 { "png" } else { "dat" };
                    fs::write(app.join(format!("item_{i}.{ext}")), data).unwrap();
                }

                let out_ipa = tmp.path().join("Fuzz.ipa");
                let info = pack_directory_to_ipa_zip_with_options(
                    &stage,
                    &["Payload"],
                    &out_ipa,
                    &PackZipOptions {
                        zip64_threshold_override: if use_z64 { Some(z64_thresh) } else { None },
                        max_wave_uncompressed_bytes: Some(wave_bytes),
                        max_wave_entries: Some(wave_entries),
                        stream_threshold_bytes: None,
                    },
                )
                .unwrap();

                let raw = fs::read(&out_ipa).unwrap();
                prop_assert_eq!(info.ipa_bytes, raw.len() as u64);
                prop_assert_eq!(info.sha256_hex, hex::encode(Sha256::digest(&raw)));

                let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
                let entries = zr.entries().to_vec();
                for (i, expected) in files.iter().enumerate() {
                    let ext = if i % 3 == 0 { "png" } else { "dat" };
                    let want_name = format!("Payload/Fuzz.app/item_{i}.{ext}");
                    let m = entries.iter().find(|e| e.name == want_name).unwrap();
                    let actual = zr.read_member_bytes(m).unwrap();
                    prop_assert_eq!(&actual, expected);
                }
            }
        }
    }
}
