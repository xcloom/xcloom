//! macOS `plutil -convert json` CAS-cached frontend for `.pbxproj` edge cases.
//!
//! Pure-Rust [`OpenStepParser`] remains the primary zero-subprocess fast path (and is used
//! exclusively on Linux). On macOS, when an Xcode project uses XML plist format, binary plist
//! format, or an unusual OpenStep syntax edge case, [`parse_pbxproj_via_plutil_cached`] invokes
//! Apple's authoritative `/usr/bin/plutil -convert json -o -`, caches the resulting JSON on disk
//! keyed by `SHA256(pbxproj_bytes)`, and converts it into the exact same [`PbxValue`] AST.

use super::{unique_cache_tmp_path, OpenStepParser, PbxValue, PbxValueRef};
use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const PLUTIL_BIN: &str = "/usr/bin/plutil";
const PLUTIL_CACHE_SUBDIR: &str = "plutil-pbxproj-v1";

/// Maximum `.pbxproj` file size read into memory (64 MiB).
pub const MAX_PBXPROJ_BYTES: usize = 64 * 1024 * 1024;

fn read_pbxproj_bytes_bounded(pbxproj_path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(pbxproj_path)
        .with_context(|| format!("stat {}", pbxproj_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to read symlinked project.pbxproj at {}",
            pbxproj_path.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!(
            "project.pbxproj path is not a regular file: {}",
            pbxproj_path.display()
        );
    }
    if meta.len() > MAX_PBXPROJ_BYTES as u64 {
        bail!(
            "project.pbxproj '{}' exceeds {} byte limit ({} bytes)",
            pbxproj_path.display(),
            MAX_PBXPROJ_BYTES,
            meta.len()
        );
    }
    let file = fs::File::open(pbxproj_path)
        .with_context(|| format!("opening {}", pbxproj_path.display()))?;
    let mut raw_bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take(MAX_PBXPROJ_BYTES as u64 + 1)
        .read_to_end(&mut raw_bytes)
        .with_context(|| format!("reading {}", pbxproj_path.display()))?;
    if raw_bytes.len() > MAX_PBXPROJ_BYTES {
        bail!(
            "project.pbxproj '{}' exceeds {} byte limit",
            pbxproj_path.display(),
            MAX_PBXPROJ_BYTES
        );
    }
    Ok(raw_bytes)
}

/// Convert a JSON value emitted by `/usr/bin/plutil -convert json` into a [`PbxValue`] AST
/// matching [`OpenStepParser`]'s representation.
pub fn json_value_to_pbx_value(val: &JsonValue) -> Result<PbxValue> {
    match val {
        JsonValue::Null => Ok(PbxValue::String(String::new())),
        JsonValue::Bool(b) => Ok(PbxValue::String(if *b { "1" } else { "0" }.to_string())),
        JsonValue::Number(n) => Ok(PbxValue::String(n.to_string())),
        JsonValue::String(s) => Ok(PbxValue::String(s.clone())),
        JsonValue::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(json_value_to_pbx_value(item)?);
            }
            Ok(PbxValue::Array(out))
        }
        JsonValue::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), json_value_to_pbx_value(v)?);
            }
            Ok(PbxValue::Dict(out))
        }
    }
}

/// Compute the content-addressed cache key for raw `project.pbxproj` bytes.
pub fn compute_plutil_pbxproj_cache_key(raw_bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-plutil-pbxproj-v1\0");
    h.update((raw_bytes.len() as u64).to_le_bytes());
    h.update(raw_bytes);
    hex::encode(h.finalize())
}

fn default_plutil_cache_dir() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    if let Ok(explicit) = std::env::var("XCLOOM_PLUTIL_CACHE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    Some(xcloom_core::cache_root::cache_root())
}

fn try_read_plutil_cache(cache_dir: &Path, key: &str) -> Option<PbxValue> {
    let path = cache_dir
        .join(PLUTIL_CACHE_SUBDIR)
        .join(format!("{key}.json"));
    let bytes = fs::read(&path).ok()?;
    let json: JsonValue = serde_json::from_slice(&bytes).ok()?;
    json_value_to_pbx_value(&json).ok()
}

fn write_plutil_cache_atomic(cache_dir: &Path, key: &str, json_bytes: &[u8]) {
    let dir = cache_dir.join(PLUTIL_CACHE_SUBDIR);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let dst = dir.join(format!("{key}.json"));
    let tmp = unique_cache_tmp_path(&dir, key, "json");
    if fs::write(&tmp, json_bytes).is_ok() && fs::rename(&tmp, &dst).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Parse `pbxproj_path` via Apple's `/usr/bin/plutil -convert json -o -`, caching the JSON output
/// under `<cache_dir>/plutil-pbxproj-v1/<sha256>.json` when `cache_dir` is provided.
///
/// Rejects symlinks and files exceeding [`MAX_PBXPROJ_BYTES`]. Returns `(PbxValue, cache_hit)`.
/// Fails on non-macOS hosts where `/usr/bin/plutil` is absent.
pub fn parse_pbxproj_via_plutil_cached(
    pbxproj_path: &Path,
    cache_dir: Option<&Path>,
) -> Result<(PbxValue, bool)> {
    let raw_bytes = read_pbxproj_bytes_bounded(pbxproj_path)?;
    parse_pbxproj_via_plutil_cached_bytes(pbxproj_path, &raw_bytes, cache_dir)
}

fn parse_pbxproj_via_plutil_cached_bytes(
    pbxproj_path: &Path,
    raw_bytes: &[u8],
    cache_dir: Option<&Path>,
) -> Result<(PbxValue, bool)> {
    let key = compute_plutil_pbxproj_cache_key(raw_bytes);
    if let Some(cdir) = cache_dir
        && let Some(hit) = try_read_plutil_cache(cdir, &key)
    {
        return Ok((hit, true));
    }
    let plutil = Path::new(PLUTIL_BIN);
    if !plutil.is_file() {
        bail!(
            "Apple plutil not available at {} (pure-Rust OpenStep parser required on this host)",
            plutil.display()
        );
    }
    let out = Command::new(plutil)
        .args(["-convert", "json", "-o", "-"])
        .arg(pbxproj_path)
        .output()
        .with_context(|| format!("running plutil -convert json on {}", pbxproj_path.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "plutil -convert json failed for {} ({}): {}",
            pbxproj_path.display(),
            xcloom_core::process_guard::exit_label(&out.status),
            stderr.trim()
        );
    }
    let json: JsonValue = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("parsing plutil JSON output for {}", pbxproj_path.display()))?;
    let pbx = json_value_to_pbx_value(&json)?;
    if let Some(cdir) = cache_dir {
        write_plutil_cache_atomic(cdir, &key, &out.stdout);
    }
    Ok((pbx, false))
}

/// Zero-copy counterpart to [`parse_pbxproj_file_with_plutil_fallback`]: parses UTF-8 OpenStep
/// `.pbxproj` files directly into a borrowed [`PbxValueRef`] backed by the raw file buffer
/// (falling back to macOS `plutil` for binary/XML plists or OpenStep edge cases) and passes the
/// borrowed root to `f`.
pub(crate) fn with_parsed_pbxproj_file_ref<T>(
    pbxproj_path: &Path,
    cache_dir: Option<&Path>,
    f: impl FnOnce(&PbxValueRef<'_>) -> Result<T>,
) -> Result<T> {
    let raw_bytes = read_pbxproj_bytes_bounded(pbxproj_path)?;
    let resolve_eff_cache = || -> Option<PathBuf> {
        if cache_dir.is_none() {
            default_plutil_cache_dir()
        } else {
            None
        }
    };
    match std::str::from_utf8(&raw_bytes) {
        Ok(raw_str) => {
            let mut parser = OpenStepParser::new(raw_str);
            match parser.parse_root_ref() {
                Ok(root) if root.as_dict().is_some() => f(&root),
                first_res => {
                    if cfg!(target_os = "macos") {
                        let owned_default = resolve_eff_cache();
                        let eff_cache = cache_dir.or(owned_default.as_deref());
                        if let Ok((pbx, _)) = parse_pbxproj_via_plutil_cached_bytes(
                            pbxproj_path,
                            &raw_bytes,
                            eff_cache,
                        ) && pbx.as_dict().is_some()
                        {
                            let root_ref = PbxValueRef::from_owned(pbx);
                            return f(&root_ref);
                        }
                    }
                    let root = first_res?;
                    f(&root)
                }
            }
        }
        Err(utf8_err) => {
            if cfg!(target_os = "macos") {
                let owned_default = resolve_eff_cache();
                let eff_cache = cache_dir.or(owned_default.as_deref());
                let (pbx, _) =
                    parse_pbxproj_via_plutil_cached_bytes(pbxproj_path, &raw_bytes, eff_cache)
                        .with_context(|| {
                            format!(
                                "parsing non-UTF-8/binary plist {} via plutil",
                                pbxproj_path.display()
                            )
                        })?;
                if pbx.as_dict().is_some() {
                    let root_ref = PbxValueRef::from_owned(pbx);
                    return f(&root_ref);
                }
                bail!(
                    "plutil returned non-dictionary root for {}",
                    pbxproj_path.display()
                );
            }
            Err(utf8_err).with_context(|| {
                format!(
                    "reading {} as UTF-8 (binary plist .pbxproj requires macOS plutil)",
                    pbxproj_path.display()
                )
            })
        }
    }
}

/// Read `pbxproj_path` with symlink refusal and a [`MAX_PBXPROJ_BYTES`] size cap, try UTF-8 +
/// pure-Rust [`OpenStepParser`], and on macOS fall back to CAS-cached `/usr/bin/plutil -convert
/// json` when the file is a binary plist (`bplist00...`), XML plist, or OpenStep syntax edge case.
pub fn parse_pbxproj_file_with_plutil_fallback(
    pbxproj_path: &Path,
    cache_dir: Option<&Path>,
) -> Result<PbxValue> {
    with_parsed_pbxproj_file_ref(pbxproj_path, cache_dir, |root| {
        Ok(root.clone().into_owned())
    })
}

/// Zero-copy counterpart to [`parse_pbxproj_root_with_plutil_fallback`], borrowing string tokens
/// directly from `raw` on the pure-Rust OpenStep fast path.
pub(crate) fn parse_pbxproj_root_ref_with_plutil_fallback<'a>(
    raw: &'a str,
    pbxproj_path: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Result<PbxValueRef<'a>> {
    let mut parser = OpenStepParser::new(raw);
    match parser.parse_root_ref() {
        Ok(root) if root.as_dict().is_some() => Ok(root),
        first_res => {
            if cfg!(target_os = "macos")
                && let Some(path) = pbxproj_path.filter(|p| p.is_file())
            {
                let owned_default = if cache_dir.is_none() {
                    default_plutil_cache_dir()
                } else {
                    None
                };
                let eff_cache = cache_dir.or(owned_default.as_deref());
                if let Ok((pbx, _)) = parse_pbxproj_via_plutil_cached(path, eff_cache)
                    && pbx.as_dict().is_some()
                {
                    return Ok(PbxValueRef::from_owned(pbx));
                }
            }
            first_res
        }
    }
}

/// Parse `raw` using the pure-Rust [`OpenStepParser`] fast path, falling back on macOS to
/// CAS-cached `/usr/bin/plutil -convert json -o -` if the file uses XML/binary plist encoding or
/// an OpenStep edge case that Apple's `plutil` accepts.
pub fn parse_pbxproj_root_with_plutil_fallback(
    raw: &str,
    pbxproj_path: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Result<PbxValue> {
    parse_pbxproj_root_ref_with_plutil_fallback(raw, pbxproj_path, cache_dir)
        .map(PbxValueRef::into_owned)
}

/// Cross-check the pure-Rust [`OpenStepParser`] output against Apple's `/usr/bin/plutil -convert json`
/// on `pbxproj_path` (macOS only), returning `Ok(true)` when both parsers agree on `rootObject`
/// and every object `isa` entry.
pub fn crosscheck_pbxproj_with_plutil(
    pbxproj_path: &Path,
    cache_dir: Option<&Path>,
) -> Result<bool> {
    let raw = fs::read_to_string(pbxproj_path)
        .with_context(|| format!("reading {}", pbxproj_path.display()))?;
    let rust_root = OpenStepParser::new(&raw).parse_root()?;
    let (plutil_root, _) = parse_pbxproj_via_plutil_cached(pbxproj_path, cache_dir)?;
    let rust_root_id = rust_root.get_str("rootObject");
    let plutil_root_id = plutil_root.get_str("rootObject");
    if rust_root_id != plutil_root_id {
        return Ok(false);
    }
    let rust_objs = rust_root
        .as_dict()
        .and_then(|d| d.get("objects"))
        .and_then(|v| v.as_dict());
    let plutil_objs = plutil_root
        .as_dict()
        .and_then(|d| d.get("objects"))
        .and_then(|v| v.as_dict());
    match (rust_objs, plutil_objs) {
        (Some(ro), Some(po)) => {
            if ro.len() != po.len() {
                return Ok(false);
            }
            for (id, rv) in ro {
                let Some(pv) = po.get(id) else {
                    return Ok(false);
                };
                if rv.get_str("isa") != pv.get_str("isa") {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_value_converts_cleanly_to_pbx_value() {
        let j = serde_json::json!({
            "archiveVersion": "1",
            "objectVersion": 56,
            "rootObject": "PROJ",
            "objects": {
                "PROJ": {
                    "isa": "PBXProject",
                    "targets": ["T1"],
                    "flag": true
                }
            }
        });
        let pbx = json_value_to_pbx_value(&j).unwrap();
        assert_eq!(pbx.get_str("rootObject"), Some("PROJ"));
        assert_eq!(pbx.get_str("objectVersion"), Some("56"));
        let objs = pbx
            .as_dict()
            .unwrap()
            .get("objects")
            .unwrap()
            .as_dict()
            .unwrap();
        let proj = objs.get("PROJ").unwrap();
        assert_eq!(proj.get_str("isa"), Some("PBXProject"));
        assert_eq!(proj.get_str("flag"), Some("1"));
        assert_eq!(proj.get_array("targets").unwrap().len(), 1);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plutil_parses_xml_plist_pbxproj_and_hits_cas_cache() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cas");
        let pbx_path = td.path().join("project.pbxproj");
        let xml_pbx = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>archiveVersion</key><string>1</string>
    <key>objectVersion</key><string>56</string>
    <key>rootObject</key><string>PROJ</string>
    <key>objects</key>
    <dict>
        <key>PROJ</key>
        <dict>
            <key>isa</key><string>PBXProject</string>
            <key>targets</key><array/>
        </dict>
    </dict>
</dict>
</plist>
"#;
        fs::write(&pbx_path, xml_pbx).unwrap();

        let (v1, hit1) = parse_pbxproj_via_plutil_cached(&pbx_path, Some(&cache)).unwrap();
        assert!(!hit1, "first plutil call must be a CAS miss");
        assert_eq!(v1.get_str("rootObject"), Some("PROJ"));

        let (v2, hit2) = parse_pbxproj_via_plutil_cached(&pbx_path, Some(&cache)).unwrap();
        assert!(hit2, "second plutil call on unchanged file must hit CAS");
        assert_eq!(v1, v2);

        // Fallback parser transparently handles XML plist `.pbxproj` on macOS!
        let fb = parse_pbxproj_root_with_plutil_fallback(xml_pbx, Some(&pbx_path), Some(&cache))
            .expect("XML plist pbxproj must parse via plutil fallback");
        assert_eq!(fb.get_str("rootObject"), Some("PROJ"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn crosscheck_agrees_between_openstep_and_plutil() {
        let td = tempfile::tempdir().unwrap();
        let pbx_path = td.path().join("project.pbxproj");
        let openstep = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		PROJ = { isa = PBXProject; targets = (); };
	};
	rootObject = PROJ;
}
"#;
        fs::write(&pbx_path, openstep).unwrap();
        assert!(crosscheck_pbxproj_with_plutil(&pbx_path, Some(td.path())).unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn binary_plist_pbxproj_parses_through_file_fallback_and_xcodeproj_parser() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cas");
        let xcodeproj = td.path().join("BinaryDemo.xcodeproj");
        fs::create_dir_all(&xcodeproj).unwrap();
        fs::create_dir_all(td.path().join("Sources")).unwrap();
        fs::write(td.path().join("Sources/App.swift"), "print(\"hi\")\n").unwrap();

        let xml_pbx = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>archiveVersion</key><string>1</string>
    <key>objectVersion</key><string>56</string>
    <key>rootObject</key><string>PROJ</string>
    <key>objects</key>
    <dict>
        <key>F1</key><dict><key>isa</key><string>PBXFileReference</string><key>lastKnownFileType</key><string>sourcecode.swift</string><key>path</key><string>Sources/App.swift</string><key>sourceTree</key><string>&lt;group&gt;</string></dict>
        <key>B1</key><dict><key>isa</key><string>PBXBuildFile</string><key>fileRef</key><string>F1</string></dict>
        <key>S1</key><dict><key>isa</key><string>PBXSourcesBuildPhase</string><key>files</key><array><string>B1</string></array></dict>
        <key>C1</key><dict><key>isa</key><string>XCBuildConfiguration</string><key>name</key><string>Debug</string><key>buildSettings</key><dict><key>PRODUCT_BUNDLE_IDENTIFIER</key><string>com.example.binary</string></dict></dict>
        <key>CL</key><dict><key>isa</key><string>XCConfigurationList</string><key>buildConfigurations</key><array><string>C1</string></array><key>defaultConfigurationName</key><string>Debug</string></dict>
        <key>GRP</key><dict><key>isa</key><string>PBXGroup</string><key>children</key><array><string>F1</string></array><key>sourceTree</key><string>&lt;group&gt;</string></dict>
        <key>T1</key><dict><key>isa</key><string>PBXNativeTarget</string><key>name</key><string>BinaryDemo</string><key>productName</key><string>BinaryDemo</string><key>productType</key><string>com.apple.product-type.application</string><key>buildConfigurationList</key><string>CL</string><key>buildPhases</key><array><string>S1</string></array><key>dependencies</key><array/></dict>
        <key>PROJ</key><dict><key>isa</key><string>PBXProject</string><key>buildConfigurationList</key><string>CL</string><key>mainGroup</key><string>GRP</string><key>targets</key><array><string>T1</string></array></dict>
    </dict>
</dict>
</plist>
"#;
        let xml_path = td.path().join("tmp.xml.pbxproj");
        let bin_path = xcodeproj.join("project.pbxproj");
        fs::write(&xml_path, xml_pbx).unwrap();
        let status = Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1", "-o"])
            .arg(&bin_path)
            .arg(&xml_path)
            .status()
            .unwrap();
        assert!(status.success(), "plutil -convert binary1 must succeed");
        let raw = fs::read(&bin_path).unwrap();
        assert!(
            raw.starts_with(b"bplist00"),
            "fixture must be real bplist00"
        );
        assert!(
            std::str::from_utf8(&raw).is_err(),
            "binary plist must be non-UTF-8"
        );

        let root = parse_pbxproj_file_with_plutil_fallback(&bin_path, Some(&cache))
            .expect("binary plist project.pbxproj must parse via plutil fallback");
        assert_eq!(root.get_str("rootObject"), Some("PROJ"));

        let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj(&xcodeproj, "Debug")
            .expect("PbxProject::parse_xcodeproj must transparently parse binary plist pbxproj");
        assert_eq!(proj.targets.len(), 1);
        assert_eq!(proj.targets[0].name, "BinaryDemo");
    }

    #[cfg(unix)]
    #[test]
    fn pbxproj_file_fallback_rejects_symlinks() {
        let td = tempfile::tempdir().unwrap();
        let real = td.path().join("real.pbxproj");
        let link = td.path().join("link.pbxproj");
        fs::write(
            &real,
            "{ archiveVersion = 1; objects = {}; rootObject = X; }",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = parse_pbxproj_file_with_plutil_fallback(&link, None)
            .expect_err("symlinked pbxproj must be refused");
        assert!(err.to_string().contains("symlink"));
    }
}
