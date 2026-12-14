use super::*;
use std::fs;
use std::io::Cursor;

/// One raw member for [`raw_zip`]: the central directory and local header both carry `declared`
/// as the uncompressed size and `crc` as the CRC-32, whatever `data` really holds.
struct RawMember<'a> {
    name: &'a str,
    method: u16,
    data: &'a [u8],
    declared: u32,
    crc: u32,
    external_attr: u32,
}

impl<'a> RawMember<'a> {
    fn stored(name: &'a str, data: &'a [u8]) -> Self {
        Self {
            name,
            method: 0,
            data,
            declared: data.len() as u32,
            crc: crc32fast::hash(data),
            external_attr: 0o100644 << 16,
        }
    }
}

/// Minimal hand-built ZIP so tests can forge sizes, CRCs, methods and duplicate names.
fn raw_zip(members: &[RawMember<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for m in members {
        let off = out.len() as u32;
        let name = m.name.as_bytes();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&m.method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&m.crc.to_le_bytes());
        out.extend_from_slice(&(m.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&m.declared.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(m.data);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&0x0314u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&m.method.to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0]);
        cd.extend_from_slice(&m.crc.to_le_bytes());
        cd.extend_from_slice(&(m.data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&m.declared.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0u8; 8]);
        cd.extend_from_slice(&m.external_attr.to_le_bytes());
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name);
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn open_bytes(bytes: &[u8]) -> (tempfile::TempDir, Result<ZipArchiveReader>) {
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("t.zip");
    fs::write(&p, bytes).unwrap();
    let r = ZipArchiveReader::open(&p);
    (td, r)
}

#[test]
fn zip_reader_rejects_oversized_cd_range_before_allocating_and_guards_offset_overflow() {
    let td = tempfile::tempdir().unwrap();
    let fake_zip = td.path().join("spoofed_cd.ipa");

    // 30-byte truncated archive whose EOCD claims cd_size = 256 MiB (`268_435_456`) at offset 0.
    let mut raw = vec![0u8; 8];
    raw.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]); // EOCD signature
    raw.extend_from_slice(&0u16.to_le_bytes()); // disk number
    raw.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    raw.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    raw.extend_from_slice(&1u16.to_le_bytes()); // total entries
    raw.extend_from_slice(&(256u32 * 1024 * 1024).to_le_bytes()); // cd_size = 256 MiB!
    raw.extend_from_slice(&0u32.to_le_bytes()); // cd_offset = 0
    raw.extend_from_slice(&0u16.to_le_bytes()); // comment len
    assert_eq!(raw.len(), 30);
    fs::write(&fake_zip, &raw).unwrap();

    // The `zip` crate requires a central directory header signature at the claimed offset, and
    // sizes its entry table from the entry count, never from `cd_size`.
    let err = match ZipArchiveReader::open(&fake_zip) {
        Ok(_) => panic!("expected spoofed central directory range to fail"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("No CDFH found"), "unexpected error: {err}");

    // Central directory offset past the end-of-central-directory record.
    raw[8 + 16..8 + 20].copy_from_slice(&0xffff_0000u32.to_le_bytes());
    fs::write(&fake_zip, &raw).unwrap();
    let err = ZipArchiveReader::open(&fake_zip).err().unwrap().to_string();
    assert!(
        err.contains("Invalid CDFH offset in EOCD"),
        "unexpected error: {err}"
    );

    // ZIP64 end record claiming 2^40 entries and a 2^60-byte central directory in a 98-byte file:
    // each entry needs at least 46 bytes before the record, so the record is refused.
    let mut z64 = Vec::new();
    z64.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
    z64.extend_from_slice(&44u64.to_le_bytes());
    z64.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z64.extend_from_slice(&(1u64 << 40).to_le_bytes()); // entries on this disk
    z64.extend_from_slice(&(1u64 << 40).to_le_bytes()); // total entries
    z64.extend_from_slice(&(1u64 << 60).to_le_bytes()); // cd_size
    z64.extend_from_slice(&0u64.to_le_bytes()); // cd_offset
    z64.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
    z64.extend_from_slice(&0u32.to_le_bytes());
    z64.extend_from_slice(&0u64.to_le_bytes()); // EOCD64 at offset 0
    z64.extend_from_slice(&1u32.to_le_bytes());
    z64.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    z64.extend_from_slice(&[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    z64.extend_from_slice(&[0xff; 8]);
    z64.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(z64.len(), 98);
    fs::write(&fake_zip, &z64).unwrap();
    let err = ZipArchiveReader::open(&fake_zip).err().unwrap().to_string();
    assert!(
        err.contains("Could not find EOCD64"),
        "unexpected error: {err}"
    );

    // Valid empty ZIP followed by synthetic overflowing `local_header_offset = u64::MAX - 8`
    let valid_empty_zip = td.path().join("empty.zip");
    let mut empty = Vec::with_capacity(22);
    empty.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    empty.resize(22, 0);
    fs::write(&valid_empty_zip, &empty).unwrap();

    let mut reader = ZipArchiveReader::open(&valid_empty_zip).unwrap();
    assert!(reader.entries().is_empty());
    let overflow_meta = ZipMemberMeta {
        name: "Payload/App.app/App".into(),
        method: 0,
        compressed_size: 4,
        uncompressed_size: 4,
        local_header_offset: u64::MAX - 8,
        crc32: 0,
        external_attr: 0,
    };
    let overflow_err = reader.read_member_bytes(&overflow_meta).unwrap_err();
    assert!(overflow_err.to_string().contains("overflow"));
}

#[test]
fn zip_reader_lists_members_and_decodes_stored_and_deflate_with_crc() {
    let text = b"let answer = 42\n".repeat(64);
    let packed = deflate(&text);
    let bytes = raw_zip(&[
        RawMember::stored("Payload/A.app/PkgInfo", b"APPL????"),
        RawMember {
            name: "Payload/A.app/main.swift",
            method: 8,
            data: &packed,
            declared: text.len() as u32,
            crc: crc32fast::hash(&text),
            external_attr: 0o100755 << 16,
        },
        RawMember {
            external_attr: 0o120777 << 16,
            ..RawMember::stored("Payload/A.app/Current", b"A")
        },
    ]);
    let (_td, r) = open_bytes(&bytes);
    let mut r = r.unwrap();
    let entries = r.entries().to_vec();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Payload/A.app/PkgInfo",
            "Payload/A.app/main.swift",
            "Payload/A.app/Current"
        ]
    );
    assert_eq!(entries[0].local_header_offset, 0);
    assert_eq!(entries[1].method, 8);
    assert_eq!(entries[1].compressed_size, packed.len() as u64);
    assert_eq!(entries[1].uncompressed_size, text.len() as u64);
    assert_eq!(entries[1].crc32, crc32fast::hash(&text));
    assert_eq!(entries[1].external_attr >> 16, 0o100755);
    assert!(entries[2].is_symlink() && !entries[1].is_symlink());

    assert_eq!(r.read_member_bytes(&entries[0]).unwrap(), b"APPL????");
    let mut sink = Vec::new();
    let n = r.copy_member_verified(&entries[1], &mut sink).unwrap();
    assert_eq!((n, sink.as_slice()), (text.len() as u64, text.as_slice()));
    assert_eq!(r.read_member_bytes(&entries[2]).unwrap(), b"A");
    assert!(!r.has_overlapping_entries().unwrap());
}

#[test]
fn zip_reader_refuses_lying_sizes_bad_crc_unknown_methods_and_foreign_metas() {
    let zeros = vec![0u8; 64 * 1024];
    let packed = deflate(&zeros);

    // Inflates past the declared size: stops at the declared size, not at the caller's cap.
    let liar = raw_zip(&[RawMember {
        name: "z.bin",
        method: 8,
        data: &packed,
        declared: 1000,
        crc: 0,
        external_attr: 0o100644 << 16,
    }]);
    let (_td, r) = open_bytes(&liar);
    let mut r = r.unwrap();
    let m = r.entries()[0].clone();
    let mut counted = Vec::new();
    let err = r
        .copy_member_bounded(&m, 1 << 30, &mut counted)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("inflates past its declared 1000 bytes"),
        "{err}"
    );
    assert!(counted.len() <= 1000);

    // Declared sizes above the caller's cap are refused before decoding.
    let err = r.read_member_bytes_bounded(&m, 999).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum allowed size"),
        "{err}"
    );

    // A stored member whose data is shorter than declared is truncated.
    let short = raw_zip(&[RawMember {
        declared: 9,
        ..RawMember::stored("s.txt", b"hello")
    }]);
    let (_td, r) = open_bytes(&short);
    let mut r = r.unwrap();
    let m = r.entries()[0].clone();
    let err = r.read_member_bytes(&m).unwrap_err();
    assert!(
        err.to_string().contains("truncated ZIP entry 's.txt'"),
        "{err}"
    );

    // CRC is checked only by the verified copy.
    let bad_crc = raw_zip(&[RawMember {
        crc: crc32fast::hash(b"hellO"),
        ..RawMember::stored("c.txt", b"hello")
    }]);
    let (_td, r) = open_bytes(&bad_crc);
    let mut r = r.unwrap();
    let m = r.entries()[0].clone();
    assert_eq!(r.read_member_bytes(&m).unwrap(), b"hello");
    let err = r.copy_member_verified(&m, &mut Vec::new()).unwrap_err();
    assert!(err.to_string().contains("fails its CRC-32 check"), "{err}");

    // Only Stored and Deflate members decode.
    let bzip = raw_zip(&[RawMember {
        method: 12,
        ..RawMember::stored("b.bin", b"BZh9")
    }]);
    let (_td, r) = open_bytes(&bzip);
    let mut r = r.unwrap();
    let m = r.entries()[0].clone();
    assert_eq!(m.method, 12);
    let err = r.read_member_bytes(&m).unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported ZIP compression method 12"),
        "{err}"
    );

    // Encrypted members (general purpose flag bit 0) are refused instead of decoded as garbage.
    let mut enc = raw_zip(&[RawMember::stored("e.txt", b"hello")]);
    let cd_flags = enc.len() - 22 - (46 + 5) + 8;
    enc[6] = 1;
    enc[cd_flags] = 1;
    let (_td, r) = open_bytes(&enc);
    let mut r = r.unwrap();
    let e = r.entries()[0].clone();
    let err = r.read_member_bytes(&e).unwrap_err();
    assert!(
        err.to_string().contains("encrypted ZIP entry 'e.txt'"),
        "{err}"
    );

    // A meta that does not come from this archive is refused.
    let forged = ZipMemberMeta {
        compressed_size: 3,
        uncompressed_size: 3,
        ..m
    };
    let err = r.read_member_bytes(&forged).unwrap_err();
    assert!(
        err.to_string()
            .contains("is not a member of this ZIP archive"),
        "{err}"
    );
}

#[test]
fn zip_reader_refuses_duplicate_names_and_reports_overlapping_members() {
    let dup = raw_zip(&[
        RawMember::stored("Payload/A.app/Info.plist", b"one"),
        RawMember::stored("Payload/A.app/Info.plist", b"two"),
    ]);
    let (_td, r) = open_bytes(&dup);
    let err = r
        .err()
        .expect("duplicate names must be refused")
        .to_string();
    assert!(err.contains("more than once"), "{err}");

    // Second central record points at the first member's local header.
    let mut overlap = raw_zip(&[
        RawMember::stored("a.txt", b"hello"),
        RawMember::stored("b.txt", b"hello"),
    ]);
    let second_cd_offset_field = overlap.len() - 22 - (46 + 5) + 42;
    overlap[second_cd_offset_field..second_cd_offset_field + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    let (_td, r) = open_bytes(&overlap);
    let mut r = r.unwrap();
    assert!(r.has_overlapping_entries().unwrap());
}

#[test]
fn zip_reader_reads_zip64_archives_written_by_the_zip_crate() {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    let body = b"zip64 member body ".repeat(100);
    w.start_file("Payload/Z.app/big.txt", opts).unwrap();
    w.write_all(&body).unwrap();
    w.set_raw_zip64_extensible_data_sector(Box::default());
    let bytes = w.finish().unwrap().into_inner();
    assert!(bytes.windows(4).any(|w| w == 0x0606_4b50u32.to_le_bytes()));
    assert!(bytes.windows(4).any(|w| w == 0x0706_4b50u32.to_le_bytes()));

    let (_td, r) = open_bytes(&bytes);
    let mut r = r.unwrap();
    let m = r.entries()[0].clone();
    assert_eq!(m.uncompressed_size, body.len() as u64);
    let mut out = Vec::new();
    r.copy_member_verified(&m, &mut out).unwrap();
    assert_eq!(out, body);
}

#[test]
fn copy_member_verified_handles_incompressible_deflate_larger_than_uncompressed() {
    // A tiny incompressible payload compressed with DEFLATE can have `compressed_size > uncompressed_size`
    // by a few RFC 1951 framing bytes; `copy_member_verified` must decode and verify its CRC-32.
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let body = b"\xfe\xed\xfa\xcf\x13\x37\x99\x42";
    w.start_file("Payload/Z.app/tiny.bin", opts).unwrap();
    w.write_all(body).unwrap();
    let bytes = w.finish().unwrap().into_inner();

    let (_td, r) = open_bytes(&bytes);
    let mut r = r.unwrap();
    let m = r.entries()[0].clone();
    assert!(
        m.compressed_size > m.uncompressed_size,
        "test fixture must exercise compressed_size ({}) > uncompressed_size ({})",
        m.compressed_size,
        m.uncompressed_size
    );
    let mut out = Vec::new();
    r.copy_member_verified(&m, &mut out).unwrap();
    assert_eq!(out, body);
}
