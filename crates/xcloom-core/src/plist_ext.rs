use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use rand::TryRng;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlistFormat {
    Binary,
    Xml,
}

pub fn read_plist_preserving_format(path: &Path) -> Result<(Dictionary, PlistFormat)> {
    let raw = fs::read(path).with_context(|| format!("reading plist {}", path.display()))?;
    let fmt = if raw.starts_with(b"bplist") {
        PlistFormat::Binary
    } else {
        PlistFormat::Xml
    };
    let val = Value::from_reader(Cursor::new(&raw))
        .with_context(|| format!("parsing plist {}", path.display()))?;
    match val {
        Value::Dictionary(dict) => Ok((dict, fmt)),
        _ => bail!("root of plist {} is not a dictionary", path.display()),
    }
}

/// Atomically serialize `dict` into a sibling `O_CREAT | O_EXCL` temporary file and rename it
/// over `path`, guaranteeing that symlinks at `path` are replaced in-place rather than silently
/// followed to overwrite an external target.
pub fn write_plist_with_format(path: &Path, dict: &Dictionary, fmt: PlistFormat) -> Result<()> {
    let val = Value::Dictionary(dict.clone());
    let mut out = Vec::new();
    match fmt {
        PlistFormat::Binary => val.to_writer_binary(&mut out)?,
        PlistFormat::Xml => val.to_writer_xml(&mut out)?,
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let base_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("plist");

    let mut tmp_path: Option<PathBuf> = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let mut nonce = [0u8; 16];
        rand::rngs::SysRng
            .try_fill_bytes(&mut nonce)
            .expect("OS CSPRNG failed");
        let cand = parent.join(format!(".{base_name}.tmp.{}", hex::encode(nonce)));
        match OpenOptions::new().write(true).create_new(true).open(&cand) {
            Ok(f) => {
                tmp_path = Some(cand);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("creating atomic temp plist in {}", parent.display())
                });
            }
        }
    }
    let tmp =
        tmp_path.ok_or_else(|| anyhow::anyhow!("failed allocating unique temp plist path"))?;
    let mut f = tmp_file.expect("tmp_file initialized with tmp_path");

    if let Err(e) = f.write_all(&out).and_then(|()| f.flush()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing temp plist {}", tmp.display()));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("persisting atomic plist {}", path.display()));
    }
    Ok(())
}

/// Read a plist dictionary from `path` (or start an empty dictionary using `default_format` when
/// `path` does not exist or is empty), set every `(key, value)` boolean entry while preserving all
/// unrelated keys and the existing plist format, and atomically write the result back to `path`.
pub fn merge_plist_bool_entries(
    path: &Path,
    entries: &[(&str, bool)],
    default_format: PlistFormat,
) -> Result<()> {
    let (mut dict, fmt) = if path.is_file() {
        let raw = fs::read(path).with_context(|| format!("reading plist {}", path.display()))?;
        if raw.is_empty() {
            (Dictionary::new(), default_format)
        } else {
            let fmt = if raw.starts_with(b"bplist") {
                PlistFormat::Binary
            } else {
                PlistFormat::Xml
            };
            let val = Value::from_reader(Cursor::new(&raw))
                .with_context(|| format!("parsing plist {}", path.display()))?;
            match val {
                Value::Dictionary(dict) => (dict, fmt),
                _ => bail!("root of plist {} is not a dictionary", path.display()),
            }
        }
    } else {
        (Dictionary::new(), default_format)
    };
    for &(key, val) in entries {
        dict.insert(key.to_string(), Value::Boolean(val));
    }
    write_plist_with_format(path, &dict, fmt)
}

/// Read the property list a CMS/PKCS#7 `.mobileprovision` signs (its `eContent`), decoding the
/// envelope in BER as Apple writes it, without spawning `security cms`. The signature is not
/// checked here.
pub fn extract_cms_plist(raw: &[u8]) -> Result<Dictionary> {
    let content =
        crate::cms_ber::signed_content(raw).context("reading .mobileprovision CMS envelope")?;
    match Value::from_reader(Cursor::new(&content))
        .context("parsing the plist inside .mobileprovision")?
    {
        Value::Dictionary(d) => Ok(d),
        _ => bail!("embedded .mobileprovision plist is not a dictionary"),
    }
}

/// Parse XML or binary plist bytes into a root `plist::Dictionary`.
pub fn parse_plist_dict_bytes(bytes: &[u8]) -> Result<Dictionary> {
    let val = Value::from_reader(Cursor::new(bytes)).context("parsing plist bytes")?;
    match val {
        Value::Dictionary(d) => Ok(d),
        _ => bail!("root of plist is not a dictionary"),
    }
}

/// Extract sorted, deduplicated `com.apple.security.application-groups` entries from an
/// entitlements XML or binary plist payload.
pub fn extract_app_groups_from_plist_bytes(bytes: &[u8]) -> Result<Vec<String>> {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let dict = parse_plist_dict_bytes(trimmed)?;
    let mut groups = std::collections::BTreeSet::new();
    if let Some(val) = dict.get("com.apple.security.application-groups") {
        let Some(arr) = val.as_array() else {
            bail!("com.apple.security.application-groups entitlement is not an array");
        };
        for item in arr {
            if let Some(s) = item.as_string().map(str::trim).filter(|s| !s.is_empty()) {
                groups.insert(s.to_string());
            }
        }
    }
    Ok(groups.into_iter().collect())
}

/// Read `CFBundleExecutable` from an app bundle's `Info.plist`.
pub fn extract_bundle_executable_from_plist(info_plist_path: &Path) -> Result<String> {
    let (dict, _) = read_plist_preserving_format(info_plist_path)?;
    let exe = dict
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Info.plist {} is missing non-empty CFBundleExecutable",
                info_plist_path.display()
            )
        })?;
    Ok(exe.to_string())
}

fn format_plist_date(d: plist::Date) -> String {
    let st: std::time::SystemTime = d.into();
    match st.duration_since(std::time::UNIX_EPOCH) {
        Ok(dur) => format!("{}.{:09}", dur.as_secs(), dur.subsec_nanos()),
        Err(err) => {
            let dur = err.duration();
            format!("-{}.{:09}", dur.as_secs(), dur.subsec_nanos())
        }
    }
}

fn format_plist_value_brief(val: &Value) -> String {
    match val {
        Value::Real(r) => format!("Real({r} [bits=0x{:016x}])", r.to_bits()),
        Value::Date(d) => format!("Date({})", format_plist_date(*d)),
        Value::Data(b) => {
            let prefix_len = b.len().min(16);
            format!(
                "Data(len={}, hex_prefix={})",
                b.len(),
                hex::encode(&b[..prefix_len])
            )
        }
        Value::Integer(i) => format!("Integer({i:?})"),
        Value::Boolean(b) => format!("Boolean({b})"),
        Value::String(s) => format!("String({s:?})"),
        Value::Uid(u) => format!("Uid({})", u.get()),
        Value::Array(a) => format!("Array(len={})", a.len()),
        Value::Dictionary(d) => format!("Dictionary(len={})", d.len()),
        other => format!("{other:?}"),
    }
}

/// Recursively compare two `plist::Value` trees for exact structural equality, treating
/// `Value::Real` via bit equality with `NaN == NaN` (`(a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits()`)
/// while enforcing exact sub-second `Date`, `Data`, `Integer`, `Boolean`, `String`, `Array`, and
/// `Dictionary` equality.
///
/// Returns `Ok` (`None`) when equal, or `Some(description)` identifying the exact first mismatched
/// key path and expected vs actual values.
pub fn diff_plist_values(expected: &Value, actual: &Value, path: &str) -> Option<String> {
    let loc = if path.is_empty() { "<root>" } else { path };
    match (expected, actual) {
        (Value::Real(a), Value::Real(b)) => {
            if (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits() {
                None
            } else {
                Some(format!(
                    "mismatch at '{loc}': expected {}, actual {}",
                    format_plist_value_brief(expected),
                    format_plist_value_brief(actual)
                ))
            }
        }
        (Value::Date(a), Value::Date(b)) => {
            if a == b {
                None
            } else {
                Some(format!(
                    "mismatch at '{loc}': expected {}, actual {}",
                    format_plist_value_brief(expected),
                    format_plist_value_brief(actual)
                ))
            }
        }
        (Value::Data(a), Value::Data(b)) => {
            if a == b {
                None
            } else {
                Some(format!(
                    "mismatch at '{loc}': expected {}, actual {}",
                    format_plist_value_brief(expected),
                    format_plist_value_brief(actual)
                ))
            }
        }
        (Value::Integer(a), Value::Integer(b)) => {
            if a == b {
                None
            } else {
                Some(format!("mismatch at '{loc}': expected {a:?}, actual {b:?}"))
            }
        }
        (Value::Boolean(a), Value::Boolean(b)) => {
            if a == b {
                None
            } else {
                Some(format!("mismatch at '{loc}': expected {a}, actual {b}"))
            }
        }
        (Value::String(a), Value::String(b)) => {
            if a == b {
                None
            } else {
                Some(format!("mismatch at '{loc}': expected {a:?}, actual {b:?}"))
            }
        }
        (Value::Uid(a), Value::Uid(b)) => {
            if a == b {
                None
            } else {
                Some(format!(
                    "mismatch at '{loc}': expected Uid({}), actual Uid({})",
                    a.get(),
                    b.get()
                ))
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            if a.len() != b.len() {
                return Some(format!(
                    "array length mismatch at '{loc}': expected {} item(s), actual {} item(s)",
                    a.len(),
                    b.len()
                ));
            }
            for (i, (ev, av)) in a.iter().zip(b.iter()).enumerate() {
                let child_path = if path.is_empty() {
                    format!("[{i}]")
                } else {
                    format!("{path}[{i}]")
                };
                if let Some(diff) = diff_plist_values(ev, av, &child_path) {
                    return Some(diff);
                }
            }
            None
        }
        (Value::Dictionary(a), Value::Dictionary(b)) => {
            let keys: std::collections::BTreeSet<&str> = a
                .keys()
                .map(String::as_str)
                .chain(b.keys().map(String::as_str))
                .collect();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.to_string()
                } else {
                    format!("{path}.{key}")
                };
                match (a.get(key), b.get(key)) {
                    (Some(ev), Some(av)) => {
                        if let Some(diff) = diff_plist_values(ev, av, &child_path) {
                            return Some(diff);
                        }
                    }
                    (Some(ev), None) => {
                        return Some(format!(
                            "missing key '{child_path}' in actual (expected {})",
                            format_plist_value_brief(ev)
                        ));
                    }
                    (None, Some(av)) => {
                        return Some(format!(
                            "unexpected extra key '{child_path}' in actual (actual {})",
                            format_plist_value_brief(av)
                        ));
                    }
                    (None, None) => {}
                }
            }
            None
        }
        _ => Some(format!(
            "type mismatch at '{loc}': expected {}, actual {}",
            format_plist_value_brief(expected),
            format_plist_value_brief(actual)
        )),
    }
}

/// Compare two plist dictionary files using [`diff_plist_values`].
pub fn diff_plist_files(expected_path: &Path, actual_path: &Path) -> Result<Option<String>> {
    let (exp_dict, _) = read_plist_preserving_format(expected_path)?;
    let (act_dict, _) = read_plist_preserving_format(actual_path)?;
    Ok(diff_plist_values(
        &Value::Dictionary(exp_dict),
        &Value::Dictionary(act_dict),
        "",
    ))
}

#[cfg(test)]
#[path = "plist_ext_tests.rs"]
mod tests;
