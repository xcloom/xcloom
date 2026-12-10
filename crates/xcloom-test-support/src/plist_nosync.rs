//! Non-fsyncing file writers for `plist::Value` used exclusively by workspace tests.
//!
//! `plist::Value::to_file_xml` and `to_file_binary` invoke `File::sync_all()`, which issues
//! `F_FULLFSYNC` on macOS and serializes concurrent test threads on the SSD write barrier.
//! Living in `xcloom-test-support` (a `[dev-dependencies]`-only crate) guarantees production
//! code cannot accidentally invoke non-fsyncing plist writes.

use std::fs;
use std::io;
use std::path::Path;

pub trait PlistWriteNoSyncExt {
    fn write_xml_nosync(&self, path: impl AsRef<Path>) -> io::Result<()>;
    fn write_binary_nosync(&self, path: impl AsRef<Path>) -> io::Result<()>;
}

impl PlistWriteNoSyncExt for plist::Value {
    fn write_xml_nosync(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let mut out = Vec::new();
        self.to_writer_xml(&mut out).map_err(io::Error::other)?;
        fs::write(path, &out)
    }

    fn write_binary_nosync(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let mut out = Vec::new();
        self.to_writer_binary(&mut out).map_err(io::Error::other)?;
        fs::write(path, &out)
    }
}
