//! Source tarballs pass the tar metadata guard: a PAX or GNU long-name record `tar` would read
//! whole into memory is refused at its header, and ordinary tarballs still unpack.

use super::unpack_source_tarball;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write as _;

#[test]
fn huge_metadata_records_in_a_source_tarball_are_refused() {
    const RECORD: u64 = 64 * 1024 * 1024;
    for kind in [tar::EntryType::XHeader, tar::EntryType::GNULongName] {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_path("meta").unwrap();
        h.set_size(RECORD);
        h.set_cksum();
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(h.as_bytes()).unwrap();
        let chunk = vec![b'a'; 1 << 20];
        for _ in 0..(RECORD >> 20) {
            gz.write_all(&chunk).unwrap();
        }
        let tgz = gz.finish().unwrap();
        let stage = tempfile::tempdir().unwrap();
        let err = unpack_source_tarball(&tgz, stage.path()).unwrap_err();
        assert!(
            format!("{err:#}").contains("metadata record"),
            "{kind:?}: {err:#}"
        );
    }
}

#[test]
fn source_tarballs_with_pax_and_long_names_still_unpack() {
    let long = format!("Sources/{}/App.swift", "d".repeat(150));
    let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    b.append_pax_extensions([("path", long.as_bytes())])
        .unwrap();
    let mut h = tar::Header::new_ustar();
    h.set_path("short").unwrap();
    h.set_size(4);
    h.set_mode(0o644);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_cksum();
    b.append(&h, &b"pax\n"[..]).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_size(4);
    h.set_mode(0o644);
    b.append_data(
        &mut h,
        format!("Lib/{}/Gnu.swift", "g".repeat(150)),
        &b"gnu\n"[..],
    )
    .unwrap();
    let tgz = b.into_inner().unwrap().finish().unwrap();
    let stage = tempfile::tempdir().unwrap();
    unpack_source_tarball(&tgz, stage.path()).unwrap();
    assert_eq!(std::fs::read(stage.path().join(&long)).unwrap(), b"pax\n");
    let gnu = stage
        .path()
        .join(format!("Lib/{}/Gnu.swift", "g".repeat(150)));
    assert_eq!(std::fs::read(gnu).unwrap(), b"gnu\n");
}
