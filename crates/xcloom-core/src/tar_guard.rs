//! A reader for `tar::Archive` that refuses tar metadata records the `tar` crate would read
//! whole into memory.
//!
//! `tar::Archive::entries` handles PAX extended headers (`x`, `g`) and GNU long names and link
//! names (`L`, `K`) itself: it reads each such record completely into a `Vec` before the caller
//! sees the next entry, with no size limit. A record of a few hundred MiB compresses to a few
//! MiB, so a small archive can make the reader allocate gigabytes before any check of the
//! caller runs. Wrap the decompressed stream in [`TarHeaderGuard`] before handing it to
//! `tar::Archive`: it follows the stream in 512-byte blocks, reads each header as it passes,
//! and fails a metadata record larger than [`MAX_TAR_METADATA_RECORD_BYTES`] before the header
//! reaches `tar`. `tar` keeps the error's kind when it wraps it, so callers map
//! [`METADATA_TOO_LARGE`] and [`UNSUPPORTED_RECORD`] to their own errors.
//!
//! Following the blocks needs each entry's data length: the header's size field (octal, or GNU
//! base-256), replaced by a preceding PAX `size=` record as `tar` does. A PAX body the guard
//! cannot parse exactly as `tar` would is refused rather than guessed at (see `pax_size`). GNU sparse entries carry
//! extension headers that break the 512-byte stride and are refused. A zero block (end of
//! archive or padding) carries no data.

use std::io::{self, Read};

/// Largest PAX or GNU long-name record accepted. Real records hold a path (a few KiB at most)
/// or a short comment such as GitHub's 52-byte commit id record.
pub const MAX_TAR_METADATA_RECORD_BYTES: u64 = 64 * 1024;

const BLOCK: usize = 512;

/// Typeflags of records `tar` reads whole before the next entry.
const METADATA_TYPEFLAGS: [u8; 4] = *b"xgLK";

/// Error kinds the guard reports.
pub const METADATA_TOO_LARGE: io::ErrorKind = io::ErrorKind::FileTooLarge;
pub const UNSUPPORTED_RECORD: io::ErrorKind = io::ErrorKind::Unsupported;

/// See the module documentation.
pub struct TarHeaderGuard<R> {
    inner: R,
    header: [u8; BLOCK],
    header_len: usize,
    /// Data and padding bytes of the current entry still to pass.
    skip: u64,
    /// The data of a PAX `x` record being collected, and how many data bytes are still to come.
    pax: Option<(Vec<u8>, u64)>,
    /// Size set by the last PAX `x` record, for the next entry.
    size_override: Option<u64>,
}

impl<R> TarHeaderGuard<R> {
    /// The wrapped reader, for callers that inspect it after `tar` is done.
    pub fn into_inner(self) -> R {
        self.inner
    }

    pub fn new(inner: R) -> Self {
        Self {
            inner,
            header: [0; BLOCK],
            header_len: 0,
            skip: 0,
            pax: None,
            size_override: None,
        }
    }
}

fn round_up(n: u64) -> u64 {
    n.div_ceil(BLOCK as u64).saturating_mul(BLOCK as u64)
}

/// A tar size field (`header[124..136]`): octal digits, or GNU base-256 when the high bit of
/// the first byte is set.
pub fn parse_size(field: &[u8]) -> io::Result<u64> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid tar size field");
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = 0;
        for (i, b) in field.iter().enumerate() {
            let b = if i == 0 { b & 0x7f } else { *b };
            if v > (u64::MAX >> 8) {
                return Err(bad());
            }
            v = (v << 8) | u64::from(b);
        }
        return Ok(v);
    }
    let digits: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|b| *b == b' ')
        .take_while(|b| *b != 0 && *b != b' ')
        .collect();
    if digits.is_empty() {
        return Ok(0);
    }
    if !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return Err(bad());
    }
    let s = std::str::from_utf8(&digits).map_err(|_| bad())?;
    u64::from_str_radix(s, 8).map_err(|_| bad())
}

/// Digits allowed in a PAX record length or `size` value (`u64::MAX` has 20).
const MAX_PAX_DIGITS: usize = 20;

fn malformed_pax(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("malformed PAX extended header: {what}"),
    )
}

fn pax_decimal(digits: &[u8], what: &str) -> io::Result<u64> {
    if digits.is_empty() || digits.len() > MAX_PAX_DIGITS || !digits.iter().all(u8::is_ascii_digit)
    {
        return Err(malformed_pax(what));
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| malformed_pax(what))
}

/// The first `size` key of a PAX `x` record body, which `tar` uses as the next entry's data
/// length.
///
/// The body must be a sequence of `"<len> key=value\n"` records, `<len>` in decimal digits and
/// counting the whole record, with no newline inside a key or value, and a `size` value must be
/// decimal digits. `tar` 0.4 splits the body on newlines and checks each piece against its
/// length; on any piece it cannot parse it ignores the whole body's `size`. Refusing every body
/// outside this stricter grammar keeps the guard from ever following a different data length
/// than `tar`: inside it, both parsers see the same records.
fn pax_size(body: &[u8]) -> io::Result<Option<u64>> {
    let mut rest = body;
    let mut size = None;
    while !rest.is_empty() {
        let sp = rest
            .iter()
            .take(MAX_PAX_DIGITS + 1)
            .position(|b| *b == b' ')
            .ok_or_else(|| malformed_pax("record without a length"))?;
        let len = pax_decimal(&rest[..sp], "record length")?;
        if len <= sp as u64 + 1 || len > rest.len() as u64 {
            return Err(malformed_pax("record length out of range"));
        }
        let (record, tail) = rest.split_at(len as usize);
        let Some((b'\n', kv)) = record[sp + 1..].split_last() else {
            return Err(malformed_pax("record not ended by a newline"));
        };
        if kv.contains(&b'\n') {
            return Err(malformed_pax("newline inside a record"));
        }
        let eq = kv
            .iter()
            .position(|b| *b == b'=')
            .ok_or_else(|| malformed_pax("record without '='"))?;
        if &kv[..eq] == b"size" && size.is_none() {
            size = Some(pax_decimal(&kv[eq + 1..], "size value")?);
        }
        rest = tail;
    }
    Ok(size)
}

/// Whether `tar` 0.4 treats this header's typeflag as an extension: it does so only for ustar
/// (`"ustar\0"`, version `"00"`) and GNU (`"ustar "`, version `" \0"`) headers. An `x` record in
/// any other header is an ordinary entry to `tar`, so its body sets no size.
fn is_recognized_header(h: &[u8; BLOCK]) -> bool {
    let (magic, version) = (&h[257..263], &h[263..265]);
    (magic == b"ustar\0" && version == b"00") || (magic == b"ustar " && version == b" \0")
}

impl<R> TarHeaderGuard<R> {
    fn on_header(&mut self) -> io::Result<()> {
        let h = self.header;
        if h.iter().all(|b| *b == 0) {
            return Ok(());
        }
        let flag = h[156];
        let size = parse_size(&h[124..136])?;
        if flag == b'S' {
            return Err(io::Error::new(
                UNSUPPORTED_RECORD,
                "GNU sparse entries are not supported",
            ));
        }
        if METADATA_TYPEFLAGS.contains(&flag) {
            if size > MAX_TAR_METADATA_RECORD_BYTES {
                return Err(io::Error::new(
                    METADATA_TOO_LARGE,
                    format!(
                        "an archive metadata record (PAX header or GNU long name) of {size} bytes exceeds {MAX_TAR_METADATA_RECORD_BYTES} bytes"
                    ),
                ));
            }
            if flag == b'x' && is_recognized_header(&h) {
                // `size` is at most MAX_TAR_METADATA_RECORD_BYTES here.
                self.pax = Some((Vec::with_capacity(size as usize), size));
            }
            self.skip = round_up(size);
            if self.skip == 0 {
                self.finish_pax()?;
            }
            return Ok(());
        }
        let data = self.size_override.take().unwrap_or(size);
        self.skip = round_up(data);
        Ok(())
    }

    fn finish_pax(&mut self) -> io::Result<()> {
        if let Some((body, _)) = self.pax.take()
            && let Some(size) = pax_size(&body)?
        {
            self.size_override = Some(size);
        }
        Ok(())
    }

    /// Follow `bytes`, which the inner reader just produced, through headers and data.
    fn observe(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.skip > 0 {
                let take = (self.skip.min(bytes.len() as u64)) as usize;
                if let Some((body, remaining)) = self.pax.as_mut() {
                    let keep = (*remaining).min(take as u64) as usize;
                    body.extend_from_slice(&bytes[..keep]);
                    *remaining -= keep as u64;
                }
                self.skip -= take as u64;
                bytes = &bytes[take..];
                if self.skip == 0 {
                    self.finish_pax()?;
                }
                continue;
            }
            let take = (BLOCK - self.header_len).min(bytes.len());
            self.header[self.header_len..self.header_len + take].copy_from_slice(&bytes[..take]);
            self.header_len += take;
            bytes = &bytes[take..];
            if self.header_len == BLOCK {
                self.header_len = 0;
                self.on_header()?;
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for TarHeaderGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        // The bytes reach `tar` only after their headers passed.
        self.observe(&buf[..n])?;
        Ok(n)
    }
}

#[cfg(test)]
#[path = "tar_guard_tests.rs"]
mod tests;
