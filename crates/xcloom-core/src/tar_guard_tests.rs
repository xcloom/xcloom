use super::*;

const HUGE: u64 = 256 * 1024 * 1024;

/// A ustar header with `name`, `typeflag` and an octal `size`. The guard does not check the
/// checksum, so none is written.
fn header(typeflag: u8, size: u64) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    h[..4].copy_from_slice(b"meta");
    let octal = format!("{size:011o}\0");
    h[124..136].copy_from_slice(octal.as_bytes());
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h
}

/// A PAX `x` record whose body is `body`, padded to the block size.
fn pax(body: &[u8]) -> Vec<u8> {
    let mut v = header(b'x', body.len() as u64).to_vec();
    v.extend(body);
    v.extend(pad(body.len() as u64));
    v
}

fn pad(len: u64) -> Vec<u8> {
    vec![0u8; (round_up(len) - len) as usize]
}

/// Read everything through the guard in small chunks, as `tar` would.
fn drain(bytes: &[u8]) -> io::Result<usize> {
    let mut g = TarHeaderGuard::new(bytes);
    let mut buf = [0u8; 100];
    let mut total = 0;
    loop {
        match g.read(&mut buf)? {
            0 => return Ok(total),
            n => total += n,
        }
    }
}

/// `header` followed by `body_len` bytes produced on demand; counts what was read.
struct Lazy {
    header: [u8; BLOCK],
    body_len: u64,
    pos: u64,
}

impl Read for Lazy {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let total = BLOCK as u64 + self.body_len;
        let mut n = 0;
        while n < buf.len() && self.pos < total {
            buf[n] = if self.pos < BLOCK as u64 {
                self.header[self.pos as usize]
            } else {
                b'a'
            };
            n += 1;
            self.pos += 1;
        }
        Ok(n)
    }
}

#[test]
fn size_fields_parse_as_octal_or_base_256() {
    assert_eq!(parse_size(b"00000001750\0").unwrap(), 0o1750);
    assert_eq!(parse_size(b"     1750 \0\0").unwrap(), 0o1750);
    assert_eq!(parse_size(&[0u8; 12]).unwrap(), 0);
    let mut b256 = [0u8; 12];
    b256[0] = 0x80;
    b256[8..].copy_from_slice(&(HUGE as u32).to_be_bytes());
    assert_eq!(parse_size(&b256).unwrap(), HUGE);
    assert!(parse_size(b"0000000017a9").is_err());
    assert!(parse_size(&[0xffu8; 12]).is_err(), "base-256 overflow");
}

/// A 256 MiB `x`, `g`, `L` or `K` record fails at its header: nothing after it is read.
#[test]
fn huge_metadata_records_fail_at_their_header() {
    for flag in METADATA_TYPEFLAGS {
        let mut g = TarHeaderGuard::new(Lazy {
            header: header(flag, HUGE),
            body_len: HUGE,
            pos: 0,
        });
        let mut buf = [0u8; BLOCK];
        let err = g.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), METADATA_TOO_LARGE, "{}", flag as char);
        assert_eq!(
            g.inner.pos, BLOCK as u64,
            "{}: read past the header",
            flag as char
        );
    }
}

#[test]
fn records_at_the_cap_and_regular_files_of_any_size_pass() {
    let cap = MAX_TAR_METADATA_RECORD_BYTES;
    let mut stream = header(b'L', cap).to_vec();
    stream.extend(vec![b'n'; cap as usize]);
    stream.extend(header(b'0', 3));
    stream.extend(b"abc");
    stream.extend(pad(3));
    stream.extend([0u8; 2 * BLOCK]);
    assert_eq!(drain(&stream).unwrap(), stream.len());
    // A regular file far larger than the metadata cap is data, not metadata.
    let mut g = TarHeaderGuard::new(Lazy {
        header: header(b'0', 2 * cap),
        body_len: 2 * cap,
        pos: 0,
    });
    let mut sink = Vec::new();
    g.read_to_end(&mut sink).unwrap();
    assert_eq!(sink.len() as u64, BLOCK as u64 + 2 * cap);
}

/// Data that looks like a huge metadata header is skipped as data, and a PAX `size=` record
/// moves the next header to where `tar` will look for it.
#[test]
fn the_guard_follows_entry_data_and_pax_sizes() {
    let evil = header(b'x', HUGE);
    // A 512-byte regular file whose content is a huge-`x` header: passes as data.
    let mut stream = header(b'0', BLOCK as u64).to_vec();
    stream.extend(evil);
    // A PAX record setting the next entry's size to 600, while its header says 0.
    let record = b"12 size=600\n";
    stream.extend(header(b'x', record.len() as u64));
    stream.extend(record);
    stream.extend(pad(record.len() as u64));
    stream.extend(header(b'0', 0));
    let mut body = vec![b'b'; 600];
    body[512..].copy_from_slice(&evil[..88]);
    stream.extend(&body);
    stream.extend(pad(600));
    stream.extend([0u8; 2 * BLOCK]);
    assert_eq!(drain(&stream).unwrap(), stream.len());
    // Without the PAX size the guard would take the body for a header and refuse it.
    let mut no_pax = header(b'0', 0).to_vec();
    no_pax.extend(evil);
    assert_eq!(drain(&no_pax).unwrap_err().kind(), METADATA_TOO_LARGE);
}

#[test]
fn sparse_entries_and_bad_sizes_are_refused() {
    assert_eq!(
        drain(&header(b'S', 10)).unwrap_err().kind(),
        UNSUPPORTED_RECORD
    );
    let mut bad = header(b'0', 0);
    bad[124..136].copy_from_slice(b"0000000009z\0");
    assert_eq!(drain(&bad).unwrap_err().kind(), io::ErrorKind::InvalidData);
    let mut pax = header(b'x', 12).to_vec();
    pax.extend(b"12 size=1x2\n");
    pax.extend(pad(12));
    assert_eq!(drain(&pax).unwrap_err().kind(), io::ErrorKind::InvalidData);
}

/// One well-formed record: `"<len> key=value\n"` with `len` counting the whole record.
fn record(kv: &str) -> Vec<u8> {
    let mut len = kv.len() + 3;
    loop {
        let r = format!("{len} {kv}\n");
        if r.len() == len {
            return r.into_bytes();
        }
        len = r.len();
    }
}

#[test]
fn pax_bodies_parse_by_length_prefix() {
    let ok = [record("path=a b/c"), record("size=600"), record("size=7")].concat();
    assert_eq!(
        pax_size(&ok).unwrap(),
        Some(600),
        "the first size wins, as in tar"
    );
    assert_eq!(pax_size(&record("comment=x")).unwrap(), None);
    assert_eq!(pax_size(b"").unwrap(), None);
    for bad in [
        &b"12 size=600"[..], // no newline
        b"11 size=600\n",    // length one short
        b"+12 size=600\n",   // sign
        b"12 size=6x0\n",    // value
        b"10 size=+6\n",     // value sign
        b"8 nokv\n",         // no '='
        b"999999999999999999999 a=b\n",
        b"12 size=600\n\n", // stray newline after a record
    ] {
        assert_eq!(
            pax_size(bad).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

/// The two bypasses found in review: a comment whose value hides a `size` line after a
/// newline, and a malformed record before a real `size`. `tar` would ignore the size in both
/// and read the next header where the guard, had it believed the size, would be skipping
/// data. The guard refuses both bodies, so the 256 MiB GNU long name after them never passes.
#[test]
fn pax_bodies_tar_would_read_differently_are_refused() {
    let hidden = record("comment=a\n9 size=1099511627776");
    let malformed_first = [b"5 a=b\n".to_vec(), record("size=1099511627776")].concat();
    for body in [hidden, malformed_first] {
        let mut prefix = pax(&body);
        prefix.extend(header(b'0', 0));
        prefix.extend(header(b'L', HUGE));
        let err = drain(&prefix).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    }
}

/// `tar` treats an `x` typeflag as a PAX header only in ustar or GNU headers; in an old-style
/// header it is an ordinary entry and its body sets no size. The guard follows the header's own
/// size there too, so it still sees the huge GNU long name that comes next.
#[test]
fn an_x_record_in_an_old_style_header_sets_no_size() {
    let body = record("size=1099511627776");
    let mut old = header(b'x', body.len() as u64);
    old[257..265].fill(0);
    let mut stream = old.to_vec();
    stream.extend(&body);
    stream.extend(pad(body.len() as u64));
    stream.extend(header(b'0', 0));
    stream.extend(header(b'L', HUGE));
    assert_eq!(drain(&stream).unwrap_err().kind(), METADATA_TOO_LARGE);
}
