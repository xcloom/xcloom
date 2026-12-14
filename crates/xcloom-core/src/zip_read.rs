//! Bounded read access to `.ipa` / `.zip` members on top of the `zip` crate.
//!
//! The `zip` crate parses the end-of-central-directory records (ZIP32 and ZIP64), the central
//! directory, ZIP64 extra fields and local headers. This module adds the policy the callers
//! (preflight, the diff oracle, xray, the worker's archive limits) rely on: duplicate names are
//! refused, every member is decoded under a byte cap, a member may not decode past or short of
//! its declared size, and only Stored and Deflate members are accepted.

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::DeflateDecoder;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use zip::read::{ArchiveOffset, Config};
use zip::ZipArchive;

/// Cap used by [`ZipArchiveReader::read_member_bytes`].
const DEFAULT_MEMBER_CAP_BYTES: u64 = 512 * 1024 * 1024;
const COPY_BUF_BYTES: usize = 256 * 1024;
/// Buffer under the `zip` crate's reader. Central directory records are parsed field by field,
/// and every member read starts with a seek, so a small buffer beats both none and the 8 KiB
/// default (16,386-entry archive, debug build: open 31 -> 18 ms, open + read all 75 -> 68 ms).
const ARCHIVE_READ_BUF_BYTES: usize = 4096;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
/// Fixed part of a local file header (signature included).
const LOCAL_HEADER_FIXED_BYTES: u64 = 30;

#[derive(Debug, Clone)]
pub struct ZipMemberMeta {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub crc32: u32,
    pub external_attr: u32,
}

impl ZipMemberMeta {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }

    pub fn is_symlink(&self) -> bool {
        let unix_mode = (self.external_attr >> 16) & 0o170000;
        unix_mode == 0o120000
    }
}

pub struct ZipArchiveReader {
    archive: ZipArchive<BufReader<File>>,
    file_len: u64,
    entries: Vec<ZipMemberMeta>,
    /// Member name -> index in both `entries` and the `zip` crate's central directory.
    index_by_name: HashMap<String, usize>,
}

/// How a member's decoded stream is checked against its central directory record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CrcCheck {
    Skip,
    Verify,
}

impl ZipArchiveReader {
    pub fn open(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("opening ZIP/IPA {}", path.display()))?;
        let file_len = file.metadata()?.len();
        // Offsets in the central directory are absolute: no self-extractor prefix is assumed.
        let config = Config {
            archive_offset: ArchiveOffset::Known(0),
        };
        let archive = ZipArchive::with_config(
            config,
            BufReader::with_capacity(ARCHIVE_READ_BUF_BYTES, file),
        )
        .map_err(|e| anyhow!("invalid ZIP archive {}: {e}", path.display()))?;
        if archive.has_duplicate_names() {
            bail!(
                "ZIP archive {} lists the same member name more than once",
                path.display()
            );
        }

        let mut entries = Vec::with_capacity(archive.len());
        let mut index_by_name = HashMap::with_capacity(archive.len());
        for index in 0..archive.len() {
            let e = archive
                .by_index_data(index)
                .map_err(|e| anyhow!("reading ZIP central directory entry {index}: {e}"))?;
            let name = String::from_utf8_lossy(e.name_raw()).into_owned();
            #[allow(deprecated)] // the only public way to get the raw method number back
            let method = e.compression().to_u16();
            let meta = ZipMemberMeta {
                name,
                method,
                compressed_size: e.compressed_size(),
                uncompressed_size: e.size(),
                local_header_offset: e.header_start(),
                crc32: e.crc32(),
                external_attr: e.external_attributes(),
            };
            // Two raw names that decode to the same lossy UTF-8 string are duplicates too.
            if index_by_name.insert(meta.name.clone(), index).is_some() {
                bail!(
                    "ZIP archive {} lists member '{}' more than once",
                    path.display(),
                    meta.name
                );
            }
            entries.push(meta);
        }

        Ok(Self {
            archive,
            file_len,
            entries,
            index_by_name,
        })
    }

    pub fn entries(&self) -> &[ZipMemberMeta] {
        &self.entries
    }

    /// True when any two members share bytes (local header or data), or a member's data runs
    /// into the central directory: the overlapped-file zip bomb shape.
    pub fn has_overlapping_entries(&mut self) -> Result<bool> {
        self.archive
            .has_overlapping_entries()
            .map_err(|e| anyhow!("locating ZIP member data: {e}"))
    }

    pub fn read_member_bytes(&mut self, meta: &ZipMemberMeta) -> Result<Vec<u8>> {
        self.read_member_bytes_bounded(meta, DEFAULT_MEMBER_CAP_BYTES)
    }

    pub fn read_member_bytes_bounded(
        &mut self,
        meta: &ZipMemberMeta,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let cap = meta.uncompressed_size.min(max_bytes).min(8 * 1024 * 1024) as usize;
        let mut out = Vec::with_capacity(cap);
        self.copy_member_bounded(meta, max_bytes, &mut out)?;
        Ok(out)
    }

    /// Decode one member into `sink` without holding it in memory, writing at most `max_bytes`.
    /// A member whose declared sizes exceed `max_bytes` is an error, and so is a stream that
    /// decodes past or short of its declared size. The CRC-32 is not checked here; use
    /// [`Self::copy_member_verified`] for that. Returns the bytes written.
    pub fn copy_member_bounded(
        &mut self,
        meta: &ZipMemberMeta,
        max_bytes: u64,
        sink: &mut dyn Write,
    ) -> Result<u64> {
        self.decode_member(meta, max_bytes, CrcCheck::Skip, sink)
    }

    /// Like [`Self::copy_member_bounded`] with the cap set to the declared size, and the decoded
    /// bytes must also match the member's CRC-32.
    pub fn copy_member_verified(
        &mut self,
        meta: &ZipMemberMeta,
        sink: &mut dyn Write,
    ) -> Result<u64> {
        self.decode_member(meta, meta.uncompressed_size, CrcCheck::Verify, sink)
    }

    fn decode_member(
        &mut self,
        meta: &ZipMemberMeta,
        max_bytes: u64,
        crc_check: CrcCheck,
        sink: &mut dyn Write,
    ) -> Result<u64> {
        let max_compressed = if meta.method == METHOD_DEFLATE {
            // RFC 1951 stored-block framing can expand incompressible data by 5 bytes per 65,535-byte
            // block plus a small stream header, so allow a tight framing margin above `max_bytes`.
            max_bytes
                .saturating_add(64)
                .saturating_add(max_bytes / 1000)
        } else {
            max_bytes
        };
        if meta.uncompressed_size > max_bytes || meta.compressed_size > max_compressed {
            bail!(
                "ZIP entry '{}' exceeds maximum allowed size ({} > {} bytes)",
                meta.name,
                meta.uncompressed_size.max(meta.compressed_size),
                max_bytes
            );
        }
        let index = self.index_of(meta)?;
        if meta.method != METHOD_STORED && meta.method != METHOD_DEFLATE {
            bail!(
                "unsupported ZIP compression method {} on {}",
                meta.method,
                meta.name
            );
        }
        let encrypted = self
            .archive
            .by_index_data(index)
            .map(|e| e.encrypted())
            .unwrap_or(true);
        if encrypted {
            bail!("encrypted ZIP entry '{}' is not supported", meta.name);
        }
        let raw = self
            .archive
            .by_index_raw(index)
            .map_err(|e| anyhow!("locating data of ZIP entry '{}': {e}", meta.name))?;
        let mut src: Box<dyn Read + '_> = if meta.method == METHOD_DEFLATE {
            Box::new(DeflateDecoder::new(BufReader::new(raw)))
        } else {
            Box::new(raw)
        };

        let declared = meta.uncompressed_size;
        let mut crc = crc32fast::Hasher::new();
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        let mut written = 0u64;
        loop {
            let n = src
                .read(&mut buf)
                .with_context(|| format!("decoding ZIP entry '{}'", meta.name))?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > declared {
                bail!(
                    "ZIP entry '{}' inflates past its declared {declared} bytes (safety cap)",
                    meta.name
                );
            }
            if crc_check == CrcCheck::Verify {
                crc.update(&buf[..n]);
            }
            sink.write_all(&buf[..n])?;
        }
        if written != declared {
            bail!(
                "truncated ZIP entry '{}': inflated to {written} bytes, central directory declares {declared}",
                meta.name
            );
        }
        if crc_check == CrcCheck::Verify && crc.finalize() != meta.crc32 {
            bail!("ZIP entry '{}' fails its CRC-32 check", meta.name);
        }
        Ok(written)
    }

    /// Resolve `meta` to its central directory index. It must describe a member of this archive.
    fn index_of(&self, meta: &ZipMemberMeta) -> Result<usize> {
        let header_end = meta
            .local_header_offset
            .checked_add(LOCAL_HEADER_FIXED_BYTES)
            .ok_or_else(|| anyhow!("ZIP local_header_offset overflow for {}", meta.name))?;
        if header_end > self.file_len {
            bail!(
                "ZIP local_header_offset ({}) out of bounds for {}-byte archive ({})",
                meta.local_header_offset,
                self.file_len,
                meta.name
            );
        }
        self.index_by_name
            .get(&meta.name)
            .copied()
            .filter(|&i| {
                let e = &self.entries[i];
                e.local_header_offset == meta.local_header_offset
                    && e.compressed_size == meta.compressed_size
                    && e.uncompressed_size == meta.uncompressed_size
                    && e.method == meta.method
            })
            .ok_or_else(|| anyhow!("'{}' is not a member of this ZIP archive", meta.name))
    }
}

#[cfg(test)]
#[path = "zip_read_tests.rs"]
mod tests;
