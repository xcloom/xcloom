use super::*;

#[test]
fn read_bounded_dylib_bytes_follows_regular_symlink_rejects_dir_and_fifo_and_enforces_cap() {
    let dir = tempfile::tempdir().unwrap();
    let regular = dir.path().join("patch.dylib");
    std::fs::write(&regular, b"macho").unwrap();

    assert_eq!(read_bounded_dylib_bytes(&regular, 16).unwrap(), b"macho");

    let cap_err = read_bounded_dylib_bytes(&regular, 4).unwrap_err();
    assert!(
        cap_err.to_string().contains("exceeds maximum allowed size"),
        "unexpected cap error: {cap_err:#}"
    );

    let dir_err = read_bounded_dylib_bytes(dir.path(), 16).unwrap_err();
    assert!(
        dir_err.to_string().contains("non-regular"),
        "unexpected dir error: {dir_err:#}"
    );

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let symlink = dir.path().join("latest.dylib");
        std::os::unix::fs::symlink(&regular, &symlink).unwrap();
        assert_eq!(read_bounded_dylib_bytes(&symlink, 16).unwrap(), b"macho");

        let fifo = dir.path().join("pipe.dylib");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        // Must return immediately (O_NONBLOCK) and reject the non-regular FIFO.
        let fifo_err = read_bounded_dylib_bytes(&fifo, 16).unwrap_err();
        assert!(
            fifo_err.to_string().contains("non-regular"),
            "unexpected fifo error: {fifo_err:#}"
        );
    }
}
