//! Copy Files items (`PbxCopyFile`) in the app bundle: where each one lands, when it is copied
//! again, and how it is copied. `app_bundle` runs one embed job per item; its digest is kept under
//! `KEY_PREFIX` in the bundle state, so an item removed from the project is pruned like any other
//! embedded entry.

use super::keys::collect_dir_files_sorted;
use super::StatHashCache;
use crate::pbxproj_build::PbxCopyFile;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::fs_clone::clone_or_copy_entry;

/// Bundle-state key prefix: `CopyFiles/<path relative to the bundle root>`.
pub(super) const KEY_PREFIX: &str = "CopyFiles/";

/// The item's path relative to the bundle root (`Contents/Frameworks/libA.dylib`).
pub(super) fn bundle_rel(item: &PbxCopyFile) -> Option<String> {
    let name = item.src.file_name()?.to_str()?;
    Some(if item.bundle_dir.is_empty() {
        name.to_string()
    } else {
        format!("{}/{name}", item.bundle_dir)
    })
}

/// The bundle path a `KEY_PREFIX` key's remainder names; `None` unless every component is a
/// plain name, so a stale key cannot point outside the bundle.
pub(super) fn disk_path(app_dir: &Path, rel: &str) -> Option<PathBuf> {
    let plain = !rel.is_empty()
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
    plain.then(|| app_dir.join(rel))
}

/// Result of [`apply`].
pub(super) struct Applied {
    pub(super) digest: String,
    /// The item was (re)copied, so the bundle changed and a `CodeSignOnCopy` item needs signing.
    pub(super) copied: bool,
}

/// Copy `item` to `dst` unless `dst` exists and the item's digest equals `prev_digest`.
pub(super) fn apply(
    item: &PbxCopyFile,
    dst: &Path,
    prev_digest: Option<&str>,
    stat_cache: &StatHashCache,
) -> Result<Applied> {
    let digest = digest(item, stat_cache)?;
    let present = fs::symlink_metadata(dst).is_ok();
    if present && prev_digest == Some(digest.as_str()) {
        return Ok(Applied {
            digest,
            copied: false,
        });
    }
    remove_entry(dst)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(&item.src, dst)?;
    if item.remove_headers_on_copy && dst.is_dir() {
        remove_copied_framework_headers(dst)?;
    }
    Ok(Applied {
        digest,
        copied: true,
    })
}

/// Copy `item` to `dst` again, whatever is there now.
pub(super) fn recopy(item: &PbxCopyFile, dst: &Path) -> Result<()> {
    remove_entry(dst)?;
    clone_or_copy_entry(&item.src, dst)?;
    if item.remove_headers_on_copy && dst.is_dir() {
        remove_copied_framework_headers(dst)?;
    }
    Ok(())
}

fn remove_entry(p: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(p) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(p)?;
        } else {
            fs::remove_file(p)?;
        }
    }
    Ok(())
}

/// Content digest of a Copy Files item: its bytes (every file of a directory, by relative path,
/// without the directories `RemoveHeadersOnCopy` drops when it is set) and its attributes.
fn digest(item: &PbxCopyFile, stat_cache: &StatHashCache) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"xcloom-copy-files-v1\0");
    h.update(item.bundle_dir.as_bytes());
    h.update([
        u8::from(item.code_sign_on_copy),
        u8::from(item.remove_headers_on_copy),
    ]);
    if item.src.is_dir() {
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        collect_dir_files_sorted(&item.src, "", &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, p) in files {
            if item.remove_headers_on_copy && is_framework_header_rel(&rel) {
                continue;
            }
            let (len, d) = stat_cache.hash_file(&p)?;
            h.update(rel.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(d);
        }
    } else {
        let (len, d) = stat_cache
            .hash_file(&item.src)
            .with_context(|| format!("Copy Files item {}", item.src.display()))?;
        h.update(len.to_le_bytes());
        h.update(d);
    }
    Ok(hex::encode(h.finalize()))
}

/// What Xcode's `RemoveHeadersOnCopy` leaves out of a copied framework: `Headers`,
/// `PrivateHeaders` and `Modules` (recorded from xcodebuild 27.2: an embedded framework keeps
/// only its binary, `Info.plist`, resources and signature).
pub(super) const REMOVED_ON_COPY: &[&str] = &["Headers", "PrivateHeaders", "Modules"];

/// A path under one of [`REMOVED_ON_COPY`] at a framework's top level or under `Versions/<v>/`.
fn is_framework_header_rel(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let at = |i: usize| parts.get(i).is_some_and(|p| REMOVED_ON_COPY.contains(p));
    at(0) || (parts.first() == Some(&"Versions") && at(2))
}

/// Xcode's `RemoveHeadersOnCopy`: drop [`REMOVED_ON_COPY`] (and their top-level symlinks in a
/// versioned framework) from a copied framework.
pub(super) fn remove_copied_framework_headers(fw: &Path) -> Result<()> {
    let mut targets: Vec<PathBuf> = REMOVED_ON_COPY.iter().map(|n| fw.join(n)).collect();
    if let Ok(rd) = fs::read_dir(fw.join("Versions")) {
        for v in rd.flatten() {
            targets.extend(REMOVED_ON_COPY.iter().map(|n| v.path().join(n)));
        }
    }
    for p in targets {
        remove_entry(&p)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_paths_of_flat_and_versioned_frameworks() {
        for (rel, header) in [
            ("Headers/A.h", true),
            ("PrivateHeaders/B.h", true),
            ("Versions/A/Headers/A.h", true),
            ("Modules/module.modulemap", true),
            ("Versions/A/Modules/K.swiftmodule/x.swiftinterface", true),
            ("Versions/A/A", false),
            ("Resources/Headers/x", false),
            ("A", false),
        ] {
            assert_eq!(is_framework_header_rel(rel), header, "{rel}");
        }
        assert_eq!(
            disk_path(Path::new("/A.app"), "Contents/Frameworks/x").as_deref(),
            Some(Path::new("/A.app/Contents/Frameworks/x"))
        );
        assert!(disk_path(Path::new("/A.app"), "../x").is_none());
        assert!(disk_path(Path::new("/A.app"), "").is_none());
    }

    #[test]
    fn copies_again_only_when_the_content_changes_and_drops_headers() {
        let td = tempfile::tempdir().unwrap();
        let fw = td.path().join("src/Kit.framework");
        fs::create_dir_all(fw.join("Versions/A/Headers")).unwrap();
        fs::write(fw.join("Versions/A/Kit"), "bin").unwrap();
        fs::write(fw.join("Versions/A/Headers/Kit.h"), "h").unwrap();
        std::os::unix::fs::symlink("Versions/A/Headers", fw.join("Headers")).unwrap();
        let item = PbxCopyFile {
            src: fw.clone(),
            bundle_dir: "Contents/Frameworks".into(),
            code_sign_on_copy: true,
            remove_headers_on_copy: true,
        };
        let app = td.path().join("A.app");
        let dst = app.join(bundle_rel(&item).unwrap());
        let cache = StatHashCache::load(&td.path().join("cache"));

        let first = apply(&item, &dst, None, &cache).unwrap();
        assert!(first.copied);
        assert!(dst.join("Versions/A/Kit").is_file());
        assert!(!dst.join("Versions/A/Headers").exists());
        assert!(fs::symlink_metadata(dst.join("Headers")).is_err());

        let again = apply(&item, &dst, Some(&first.digest), &cache).unwrap();
        assert!(!again.copied);
        assert_eq!(again.digest, first.digest);

        // A header edit does not change what is copied; a binary edit does.
        fs::write(fw.join("Versions/A/Headers/Kit.h"), "h2").unwrap();
        assert!(
            !apply(&item, &dst, Some(&first.digest), &cache)
                .unwrap()
                .copied
        );
        fs::write(fw.join("Versions/A/Kit"), "bin2").unwrap();
        let edited = apply(&item, &dst, Some(&first.digest), &cache).unwrap();
        assert!(edited.copied);
        assert_eq!(fs::read(dst.join("Versions/A/Kit")).unwrap(), b"bin2");
    }
}
