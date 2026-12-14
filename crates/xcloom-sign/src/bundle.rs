use crate::hash::{fast_sha1, fast_sha256};
use crate::seal::extract_nested_code_seal;
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::macho::{FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64};
use xcloom_core::plist_ext::read_plist_preserving_format;

// --- Apple Bundle (`_CodeSignature/CodeResources` + macOS Versioned Framework + Nested Bundles) ---

pub(crate) fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Resolve the concrete sealed content root of a bundle:
/// - macOS versioned `.framework` (`Foo.framework/Versions/A` via `Versions/Current`): `(Versions/A, true)`
/// - macOS `Contents/` bundle (`App.app/Contents`): `(App.app/Contents, true)`
/// - iOS / watchOS / tvOS / visionOS flat bundle (`App.app`, `Foo.framework`): `(item_path, false)`
pub(crate) fn resolve_bundle_seal_root(item_path: &Path) -> Result<(PathBuf, bool)> {
    let versions_dir = item_path.join("Versions");
    if versions_dir.is_dir() && !is_regular_non_symlink_file(&item_path.join("Info.plist")) {
        let current_link = versions_dir.join("Current");
        if let Ok(target) = fs::read_link(&current_link) {
            let cand = if target.is_relative() {
                versions_dir.join(&target)
            } else {
                target
            };
            if cand.is_dir() {
                return Ok((cand, true));
            }
        }
        if current_link.is_dir()
            && let Ok(real) = fs::canonicalize(&current_link)
        {
            return Ok((real, true));
        }
        for e in fs::read_dir(&versions_dir)?.flatten() {
            let p = e.path();
            if let Ok(sm) = fs::symlink_metadata(&p)
                && sm.is_dir()
                && !sm.file_type().is_symlink()
            {
                return Ok((p, true));
            }
        }
    }
    if item_path.join("Contents").is_dir()
        && !is_regular_non_symlink_file(&item_path.join("Info.plist"))
    {
        return Ok((item_path.join("Contents"), true));
    }
    Ok((item_path.to_path_buf(), false))
}

/// `rules2` nested-code locations of a macOS `Contents/` seal root (`^(Frameworks|...|MacOS|...)/`).
pub(crate) fn is_in_macos_nested_code_location(rel: &str) -> bool {
    const CONTAINERS: [&str; 10] = [
        "Frameworks/",
        "SharedFrameworks/",
        "PlugIns/",
        "Plug-ins/",
        "XPCServices/",
        "Helpers/",
        "MacOS/",
        "Library/Automator/",
        "Library/Spotlight/",
        "Library/LoginItems/",
    ];
    CONTAINERS.iter().any(|c| rel.starts_with(c))
}

/// `true` when `path` is a thin or universal Mach-O whose (first) slice is an executable, dylib,
/// or loadable bundle (`MH_EXECUTE`, `MH_DYLIB`, `MH_BUNDLE`): code that must carry its own
/// signature. Detection is by magic and header, never by file extension; Java `.class` files that
/// share `0xCAFEBABE` are rejected because their "first slice" is not a Mach-O header.
pub fn is_signable_macho_file(path: &Path) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 32];
    let Ok(n) = f.read(&mut hdr) else {
        return false;
    };
    if n < 16 {
        return false;
    }
    let thin_filetype = |h: &[u8]| -> Option<u32> {
        let magic = u32::from_be_bytes(h[0..4].try_into().ok()?);
        match magic {
            MH_CIGAM_64 | MH_CIGAM => Some(u32::from_le_bytes(h[12..16].try_into().ok()?)),
            MH_MAGIC_64 | MH_MAGIC => Some(u32::from_be_bytes(h[12..16].try_into().ok()?)),
            _ => None,
        }
    };
    let filetype = match u32::from_be_bytes(hdr[0..4].try_into().unwrap()) {
        FAT_MAGIC | FAT_MAGIC_64 => {
            let is64 = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) == FAT_MAGIC_64;
            let nfat = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
            if !(1..=64).contains(&nfat) || n < 24 {
                return false;
            }
            let off = if is64 {
                if n < 32 {
                    return false;
                }
                u64::from_be_bytes(hdr[16..24].try_into().unwrap())
            } else {
                u64::from(u32::from_be_bytes(hdr[16..20].try_into().unwrap()))
            };
            let mut slice_hdr = [0u8; 16];
            if f.seek(SeekFrom::Start(off)).is_err() || f.read_exact(&mut slice_hdr).is_err() {
                return false;
            }
            thin_filetype(&slice_hdr)
        }
        _ => thin_filetype(&hdr[..16]),
    };
    matches!(filetype, Some(0x2 | 0x6 | 0x8))
}

pub(crate) const BSD_AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// Validate that `slice_off..slice_off + slice_len` starts with the BSD `ar` archive magic
/// (`!<arch>\n`) followed by at least one structurally valid 60-byte `ar_hdr` whose `ar_fmag` is
/// ``"`\n"`` and whose decimal `ar_size` fits inside the slice.
pub(crate) fn is_valid_bsd_ar_slice<R: std::io::Read + std::io::Seek>(
    r: &mut R,
    slice_off: u64,
    slice_len: u64,
) -> bool {
    if slice_len < 68 {
        return false;
    }
    let mut head = [0u8; 68];
    if r.seek(std::io::SeekFrom::Start(slice_off)).is_err() || r.read_exact(&mut head).is_err() {
        return false;
    }
    if &head[0..8] != BSD_AR_MAGIC || &head[66..68] != b"`\n" {
        return false;
    }
    let Ok(size_str) = std::str::from_utf8(&head[56..66]) else {
        return false;
    };
    let Ok(member_size) = size_str.trim().parse::<u64>() else {
        return false;
    };
    68u64
        .checked_add(member_size)
        .is_some_and(|end| end <= slice_len)
}

/// `true` when `path` is a real BSD `ar` static archive (`!<arch>\n` with a valid member header)
/// or a universal Mach-O FAT archive (`FAT_MAGIC` / `FAT_MAGIC_64`, e.g. from `lipo -create`)
/// whose slices are all valid BSD `ar` static archives.
pub fn is_static_ar_archive_file(path: &Path) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    let file_len = meta.len();
    if file_len < 68 {
        return false;
    }
    let mut hdr = [0u8; 8];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    if &hdr == BSD_AR_MAGIC {
        return is_valid_bsd_ar_slice(&mut f, 0, file_len);
    }
    let magic = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let (entry_sz, is64) = match magic {
        FAT_MAGIC => (20usize, false),
        FAT_MAGIC_64 => (32usize, true),
        _ => return false,
    };
    let nfat = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if !(1..=64).contains(&nfat) {
        return false;
    }
    let table_len = match nfat.checked_mul(entry_sz) {
        Some(n) if 8u64.saturating_add(n as u64) <= file_len => n,
        _ => return false,
    };
    let mut table = vec![0u8; table_len];
    if f.seek(SeekFrom::Start(8)).is_err() || f.read_exact(&mut table).is_err() {
        return false;
    }
    for i in 0..nfat {
        let p = i * entry_sz;
        let (off, sz) = if is64 {
            (
                u64::from_be_bytes(table[p + 8..p + 16].try_into().unwrap()),
                u64::from_be_bytes(table[p + 16..p + 24].try_into().unwrap()),
            )
        } else {
            (
                u64::from(u32::from_be_bytes(table[p + 8..p + 12].try_into().unwrap())),
                u64::from(u32::from_be_bytes(
                    table[p + 12..p + 16].try_into().unwrap(),
                )),
            )
        };
        if off.checked_add(sz).is_none_or(|end| end > file_len)
            || !is_valid_bsd_ar_slice(&mut f, off, sz)
        {
            return false;
        }
    }
    true
}

/// A directory that is a code bundle: a `.framework`, or a directory with a code-bundle extension
/// and an `Info.plist` (flat) or `Contents/Info.plist` (macOS). Compiled resource folders that also
/// carry an `Info.plist` (`.storyboardc`, `.nib`) are not code and are sealed as resources.
pub(crate) fn is_code_bundle_dir(p: &Path) -> bool {
    let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    if ext == "framework" {
        return true;
    }
    matches!(
        ext,
        "app"
            | "appex"
            | "xpc"
            | "bundle"
            | "plugin"
            | "systemextension"
            | "kext"
            | "dext"
            | "qlgenerator"
            | "mdimporter"
            | "saver"
            | "prefPane"
    ) && (is_regular_non_symlink_file(&p.join("Info.plist"))
        || is_regular_non_symlink_file(&p.join("Contents/Info.plist")))
}

/// Canonical path of a bundle's main executable (`CFBundleExecutable`), which is signed as part of
/// the bundle itself rather than as a separate nested item.
pub(crate) fn bundle_main_executable(bundle: &Path) -> Option<PathBuf> {
    let (seal_root, _) = resolve_bundle_seal_root(bundle).ok()?;
    let info = [
        seal_root.join("Info.plist"),
        seal_root.join("Resources/Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let (pl, _) = read_plist_preserving_format(&info).ok()?;
    let exec = pl
        .get("CFBundleExecutable")?
        .as_string()?
        .trim()
        .to_string();
    if exec.is_empty() || exec.contains('/') {
        return None;
    }
    [seal_root.join("MacOS").join(&exec), seal_root.join(&exec)]
        .into_iter()
        .find(|p| p.is_file())
        .and_then(|p| fs::canonicalize(p).ok())
}
pub(crate) fn build_bundle_code_resources_xml(
    enclosing_root: &Path,
    seal_root: &Path,
    excluded_exec_rels: &[String],
    is_macos_layout: bool,
) -> Result<Vec<u8>> {
    let mut files1 = Dictionary::new();
    let mut files2 = Dictionary::new();

    let mut rel_files = Vec::new();
    let mut rel_symlinks = Vec::new();
    let mut nested_code_items = Vec::new();
    collect_bundle_files(
        seal_root,
        seal_root,
        is_macos_layout,
        excluded_exec_rels,
        &mut rel_files,
        &mut rel_symlinks,
        &mut nested_code_items,
    )?;
    rel_files.sort();
    rel_symlinks.sort();
    nested_code_items.sort();

    for (rel, full_path) in nested_code_items {
        // Nested code must already be signed (inner-to-outer order); never drop it from the seal.
        let (cdhash_20, req_str) = extract_nested_code_seal(&full_path, enclosing_root)
            .ok_or_else(|| {
                anyhow::anyhow!(
                "nested code '{rel}' in '{}' is not signed; sign nested code before its container",
                seal_root.display()
            )
            })?;
        let mut d2 = Dictionary::new();
        d2.insert("cdhash".into(), Value::Data(cdhash_20));
        d2.insert("requirement".into(), Value::String(req_str));
        files2.insert(rel, Value::Dictionary(d2));
    }

    for (rel, target) in rel_symlinks {
        if rel == "Info.plist"
            || rel == "PkgInfo"
            || rel.starts_with("_CodeSignature/")
            || excluded_exec_rels.iter().any(|e| e == &rel)
        {
            continue;
        }
        let mut d2 = Dictionary::new();
        d2.insert("symlink".into(), Value::String(target));
        files2.insert(rel, Value::Dictionary(d2));
    }

    let hashed: Vec<(String, Vec<u8>, Vec<u8>, bool)> = rel_files
        .into_par_iter()
        .filter(|rel| {
            if rel.starts_with("_CodeSignature/") {
                return false;
            }
            if is_macos_layout && (rel == "Info.plist" || rel == "PkgInfo") {
                return false;
            }
            if excluded_exec_rels.iter().any(|e| e == rel) {
                return false;
            }
            let fname = rel.rsplit('/').next().unwrap_or(rel.as_str());
            if fname == ".DS_Store" || fname.starts_with("._") {
                return false;
            }
            if fname == "locversion.plist" && rel.contains(".lproj/") {
                return false;
            }
            true
        })
        .map(|rel| -> Result<(String, Vec<u8>, Vec<u8>, bool)> {
            let full = seal_root.join(&rel);
            let data = fs::read(&full)?;
            let (h1_arr, h2_arr) = if data.len() >= 256 * 1024 {
                rayon::join(|| fast_sha1(&data), || fast_sha256(&data))
            } else {
                (fast_sha1(&data), fast_sha256(&data))
            };
            let h1 = h1_arr.to_vec();
            let h2 = h2_arr.to_vec();
            let is_opt_lproj = rel.contains(".lproj/")
                && !rel.starts_with("Base.lproj/")
                && !rel.starts_with("Resources/Base.lproj/");
            Ok((rel, h1, h2, is_opt_lproj))
        })
        .collect::<Result<Vec<_>>>()?;

    for (rel, h1, h2, is_opt) in hashed {
        let include_in_v1 = if is_macos_layout {
            rel.starts_with("Resources/") || rel == "version.plist"
        } else {
            rel != "embedded.mobileprovision" && rel != "embedded.provisionprofile"
        };
        if include_in_v1 {
            if is_opt {
                let mut d1 = Dictionary::new();
                d1.insert("hash".into(), Value::Data(h1));
                d1.insert("optional".into(), Value::Boolean(true));
                files1.insert(rel.clone(), Value::Dictionary(d1));
            } else {
                files1.insert(rel.clone(), Value::Data(h1));
            }
        }
        // Top-level Info.plist & PkgInfo are omitted from v2 files2 (`omit = true, weight = 20`),
        // whereas macOS `Resources/Info.plist` IS sealed in v2 files2.
        if rel != "Info.plist" && rel != "PkgInfo" {
            let mut d2 = Dictionary::new();
            d2.insert("hash2".into(), Value::Data(h2));
            if is_opt {
                d2.insert("optional".into(), Value::Boolean(true));
            }
            files2.insert(rel, Value::Dictionary(d2));
        }
    }

    let mut rules1 = Dictionary::new();
    let mut rules2 = Dictionary::new();

    if is_macos_layout {
        let mut lproj_rule = Dictionary::new();
        lproj_rule.insert("optional".into(), Value::Boolean(true));
        lproj_rule.insert("weight".into(), Value::Real(1000.0));
        let mut locver_rule = Dictionary::new();
        locver_rule.insert("omit".into(), Value::Boolean(true));
        locver_rule.insert("weight".into(), Value::Real(1100.0));
        let mut base_rule = Dictionary::new();
        base_rule.insert("weight".into(), Value::Real(1010.0));
        let mut nested10 = Dictionary::new();
        nested10.insert("nested".into(), Value::Boolean(true));
        nested10.insert("weight".into(), Value::Real(10.0));

        rules1.insert("^Resources/".into(), Value::Boolean(true));
        rules1.insert(
            "^Resources/.*\\.lproj/".into(),
            Value::Dictionary(lproj_rule.clone()),
        );
        rules1.insert(
            "^Resources/.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule.clone()),
        );
        rules1.insert(
            "^Resources/Base\\.lproj/".into(),
            Value::Dictionary(base_rule.clone()),
        );
        rules1.insert("^version.plist$".into(), Value::Boolean(true));

        let mut dsym_rule = Dictionary::new();
        dsym_rule.insert("weight".into(), Value::Real(11.0));
        rules2.insert(".*\\.dSYM($|/)".into(), Value::Dictionary(dsym_rule));
        let mut ds_rule = Dictionary::new();
        ds_rule.insert("omit".into(), Value::Boolean(true));
        ds_rule.insert("weight".into(), Value::Real(2000.0));
        rules2.insert("^(.*/)?\\.DS_Store$".into(), Value::Dictionary(ds_rule));
        rules2.insert(
            "^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/".into(),
            Value::Dictionary(nested10.clone()),
        );
        rules2.insert("^.*".into(), Value::Boolean(true));
        let mut omit20 = Dictionary::new();
        omit20.insert("omit".into(), Value::Boolean(true));
        omit20.insert("weight".into(), Value::Real(20.0));
        rules2.insert("^Info\\.plist$".into(), Value::Dictionary(omit20.clone()));
        rules2.insert("^PkgInfo$".into(), Value::Dictionary(omit20));
        let mut w20 = Dictionary::new();
        w20.insert("weight".into(), Value::Real(20.0));
        rules2.insert("^Resources/".into(), Value::Dictionary(w20.clone()));
        rules2.insert(
            "^Resources/.*\\.lproj/".into(),
            Value::Dictionary(lproj_rule),
        );
        rules2.insert(
            "^Resources/.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule),
        );
        rules2.insert(
            "^Resources/Base\\.lproj/".into(),
            Value::Dictionary(base_rule),
        );
        rules2.insert("^[^/]+$".into(), Value::Dictionary(nested10));
        rules2.insert(
            "^embedded\\.provisionprofile$".into(),
            Value::Dictionary(w20.clone()),
        );
        rules2.insert("^version\\.plist$".into(), Value::Dictionary(w20));
    } else {
        rules1.insert("^.*".into(), Value::Boolean(true));
        let mut lproj_rule = Dictionary::new();
        lproj_rule.insert("optional".into(), Value::Boolean(true));
        lproj_rule.insert("weight".into(), Value::Real(1000.0));
        rules1.insert("^.*\\.lproj/".into(), Value::Dictionary(lproj_rule.clone()));
        let mut locver_rule = Dictionary::new();
        locver_rule.insert("omit".into(), Value::Boolean(true));
        locver_rule.insert("weight".into(), Value::Real(1100.0));
        rules1.insert(
            "^.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule.clone()),
        );
        let mut base_rule = Dictionary::new();
        base_rule.insert("weight".into(), Value::Real(1010.0));
        rules1.insert(
            "^Base\\.lproj/".into(),
            Value::Dictionary(base_rule.clone()),
        );
        rules1.insert("^version.plist$".into(), Value::Boolean(true));

        let mut dsym_rule = Dictionary::new();
        dsym_rule.insert("weight".into(), Value::Real(11.0));
        rules2.insert(".*\\.dSYM($|/)".into(), Value::Dictionary(dsym_rule));
        let mut ds_rule = Dictionary::new();
        ds_rule.insert("omit".into(), Value::Boolean(true));
        ds_rule.insert("weight".into(), Value::Real(2000.0));
        rules2.insert("^(.*/)?\\.DS_Store$".into(), Value::Dictionary(ds_rule));
        rules2.insert("^.*".into(), Value::Boolean(true));
        rules2.insert("^.*\\.lproj/".into(), Value::Dictionary(lproj_rule));
        rules2.insert(
            "^.*\\.lproj/locversion.plist$".into(),
            Value::Dictionary(locver_rule),
        );
        rules2.insert("^Base\\.lproj/".into(), Value::Dictionary(base_rule));
        let mut omit20 = Dictionary::new();
        omit20.insert("omit".into(), Value::Boolean(true));
        omit20.insert("weight".into(), Value::Real(20.0));
        rules2.insert("^Info\\.plist$".into(), Value::Dictionary(omit20.clone()));
        rules2.insert("^PkgInfo$".into(), Value::Dictionary(omit20));
        let mut w20 = Dictionary::new();
        w20.insert("weight".into(), Value::Real(20.0));
        rules2.insert(
            "^embedded\\.provisionprofile$".into(),
            Value::Dictionary(w20.clone()),
        );
        rules2.insert("^version\\.plist$".into(), Value::Dictionary(w20));
    }

    let mut root = Dictionary::new();
    root.insert("files".into(), Value::Dictionary(files1));
    root.insert("files2".into(), Value::Dictionary(files2));
    root.insert("rules".into(), Value::Dictionary(rules1));
    root.insert("rules2".into(), Value::Dictionary(rules2));

    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml)?;
    Ok(xml)
}

pub(crate) fn collect_bundle_files(
    root: &Path,
    cur: &Path,
    is_macos_layout: bool,
    excluded_exec_rels: &[String],
    out_files: &mut Vec<String>,
    out_symlinks: &mut Vec<(String, String)>,
    out_nested_code: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(cur).with_context(|| format!("reading {}", cur.display()))? {
        let entry = entry?;
        let p = entry.path();
        let sm = fs::symlink_metadata(&p)?;
        let rel = p
            .strip_prefix(root)?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == ".DS_Store" || fname.starts_with("._") {
            continue;
        }
        if sm.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&p) {
                out_symlinks.push((rel, target.to_string_lossy().into_owned()));
            }
            continue;
        }
        // In macOS nested-code locations, code (bundles and Mach-O executables / dylibs, found by
        // magic) is sealed by `cdhash`; plain sub-directories are walked and plain files are hashed.
        if is_macos_layout
            && is_in_macos_nested_code_location(&rel)
            && !excluded_exec_rels.iter().any(|e| e == &rel)
        {
            let is_nested_code = if sm.is_dir() {
                is_code_bundle_dir(&p)
            } else {
                sm.is_file() && is_signable_macho_file(&p)
            };
            if is_nested_code {
                out_nested_code.push((rel, p));
                continue;
            }
        }
        if sm.is_dir() {
            collect_bundle_files(
                root,
                &p,
                is_macos_layout,
                excluded_exec_rels,
                out_files,
                out_symlinks,
                out_nested_code,
            )?;
        } else if sm.is_file() {
            out_files.push(rel);
        }
    }
    Ok(())
}

/// Kind of main executable carried by a validated Apple bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BundleExecutableKind {
    /// Standard thin or universal Mach-O binary (`MH_EXECUTE`, `MH_DYLIB`, `MH_BUNDLE`).
    MachO,
    /// Real BSD `ar` static archive (thin `!<arch>\n` or universal FAT archive wrapping `ar`
    /// slices) inside a `.framework` bundle, signed with detached `_CodeSignature` blobs
    /// (`Format=bundle with generic`) matching Apple `codesign`.
    StaticArArchive,
}

/// Validated main executable of an Apple bundle.
pub(crate) struct ValidatedBundleExecutable {
    pub(crate) path: PathBuf,
    pub(crate) rel_path: String,
    pub(crate) kind: BundleExecutableKind,
}

/// Validated layout of an Apple bundle directory prior to signing or verifying.
pub(crate) struct ValidatedBundle {
    pub(crate) seal_root: PathBuf,
    pub(crate) is_macos_layout: bool,
    pub(crate) bundle_id: String,
    pub(crate) info_raw: Vec<u8>,
    /// Path of `Info.plist` relative to `seal_root` (`"Info.plist"` or `"Resources/Info.plist"`).
    pub(crate) info_rel: String,
    /// Present whenever the bundle declares `CFBundleExecutable` (Mach-O binary, or a real BSD
    /// `ar` static archive inside a `.framework`).
    pub(crate) executable: Option<ValidatedBundleExecutable>,
}

/// Bundle extensions that must always carry a non-empty `CFBundleExecutable` pointing to a regular
/// Mach-O binary (or, for `.framework`, a real BSD `ar` static archive), unlike resource-only
/// `.bundle` packages.
pub(crate) fn bundle_requires_main_executable(item_path: &Path) -> bool {
    matches!(
        item_path.extension().and_then(|s| s.to_str()),
        Some("app" | "appex" | "framework" | "xpc" | "systemextension" | "kext" | "dext")
    )
}

/// Validate that a bundle directory has a readable `Info.plist` (flat `Info.plist`, macOS
/// `Contents/Info.plist`, or macOS versioned framework `Versions/<V>/Resources/Info.plist`) and,
/// whenever required by the bundle type or declared via `CFBundleExecutable`, a regular non-symlink
/// Mach-O main executable (or, for `.framework`, a real BSD `ar` static archive) inside the bundle.
pub(crate) fn validate_bundle_for_codesign(item_path: &Path) -> Result<ValidatedBundle> {
    if !item_path.is_dir() {
        bail!(
            "signing target is not a valid bundle directory: {}",
            item_path.display()
        );
    }
    let (seal_root, is_macos_layout) = resolve_bundle_seal_root(item_path)?;

    let (info_path, info_rel) = [
        (seal_root.join("Info.plist"), "Info.plist".to_string()),
        (
            seal_root.join("Resources").join("Info.plist"),
            "Resources/Info.plist".to_string(),
        ),
    ]
    .into_iter()
    .find(|(p, _)| is_regular_non_symlink_file(p))
    .ok_or_else(|| {
        anyhow::anyhow!(
            "bundle '{}' is missing Info.plist (bundle format unrecognized, invalid, or unsuitable)",
            item_path.display()
        )
    })?;

    let info_raw = fs::read(&info_path)
        .with_context(|| format!("reading bundle Info.plist at {}", info_path.display()))?;
    let (pl, _) = read_plist_preserving_format(&info_path)
        .with_context(|| format!("parsing bundle Info.plist at {}", info_path.display()))?;

    let bundle_id = pl
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();
    let exec_name = pl
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(ref exec) = exec_name
        && (exec.contains('/') || exec.contains('\\') || exec == "." || exec == "..")
    {
        bail!(
            "invalid CFBundleExecutable '{exec}' in {}",
            seal_root.display()
        );
    }

    let is_framework = item_path.extension().and_then(|s| s.to_str()) == Some("framework");
    let is_resource_bundle = item_path.extension().and_then(|s| s.to_str()) == Some("bundle");
    let executable = match exec_name {
        Some(exec) => {
            let p_macos = seal_root.join("MacOS").join(&exec);
            let p_direct = seal_root.join(&exec);
            let found = if is_regular_non_symlink_file(&p_macos) {
                Some((p_macos.clone(), format!("MacOS/{exec}")))
            } else if is_regular_non_symlink_file(&p_direct) {
                Some((p_direct.clone(), exec.clone()))
            } else {
                None
            };
            match found {
                Some((exec_path, exec_rel)) => {
                    let kind = if is_signable_macho_file(&exec_path) {
                        BundleExecutableKind::MachO
                    } else if is_framework && is_static_ar_archive_file(&exec_path) {
                        BundleExecutableKind::StaticArArchive
                    } else {
                        bail!(
                            "bundle '{}' main executable '{}' is not a valid Mach-O binary (bundle format unrecognized, invalid, or unsuitable)",
                            item_path.display(),
                            exec_path.display()
                        );
                    };
                    Some(ValidatedBundleExecutable {
                        path: exec_path,
                        rel_path: exec_rel,
                        kind,
                    })
                }
                None => {
                    // Xcode resource-only `type: bundle` targets with `GENERATE_INFOPLIST_FILE`
                    // emit `CFBundleExecutable=<Name>` in `Info.plist` while producing no binary
                    // on disk. Match Apple `codesign` by treating `.bundle` as resource-only when
                    // no entry exists at `MacOS/<exec>` or `<exec>`; if a non-regular/symlink
                    // entry exists there, or for any other bundle extension (`.app`, `.appex`,
                    // `.framework`, `.xpc`, ...), fail closed.
                    let any_entry_exists = fs::symlink_metadata(&p_macos).is_ok()
                        || fs::symlink_metadata(&p_direct).is_ok();
                    if is_resource_bundle && !any_entry_exists {
                        None
                    } else {
                        bail!(
                            "bundle '{}' declares CFBundleExecutable '{}' in Info.plist, but no regular executable file exists in {} (bundle format unrecognized, invalid, or unsuitable)",
                            item_path.display(),
                            exec,
                            seal_root.display()
                        );
                    }
                }
            }
        }
        None => {
            if bundle_requires_main_executable(item_path) {
                bail!(
                    "bundle '{}' is missing a non-empty CFBundleExecutable in Info.plist (bundle format unrecognized, invalid, or unsuitable)",
                    item_path.display()
                );
            }
            None
        }
    };

    Ok(ValidatedBundle {
        seal_root,
        is_macos_layout,
        bundle_id,
        info_raw,
        info_rel,
        executable,
    })
}
