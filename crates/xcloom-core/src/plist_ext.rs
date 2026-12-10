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
mod tests {
    use super::*;

    #[test]
    fn xml_plist_roundtrip_preserves_xml_format_and_keys() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("Info.plist");
        let mut d = Dictionary::new();
        d.insert(
            "CFBundleIdentifier".into(),
            Value::String("dev.xcloom.app".into()),
        );
        d.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
        write_plist_with_format(&p, &d, PlistFormat::Xml).unwrap();

        let (read_d, fmt) = read_plist_preserving_format(&p).unwrap();
        assert_eq!(fmt, PlistFormat::Xml);
        assert_eq!(
            read_d.get("CFBundleIdentifier").and_then(Value::as_string),
            Some("dev.xcloom.app")
        );
    }

    #[test]
    fn binary_plist_roundtrip_preserves_bplist_magic_and_values() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("Info.plist");
        let mut d = Dictionary::new();
        d.insert("DTXcode".into(), Value::String("2710".into()));
        d.insert(
            "UIDeviceFamily".into(),
            Value::Array(vec![Value::Integer(1.into()), Value::Integer(2.into())]),
        );
        write_plist_with_format(&p, &d, PlistFormat::Binary).unwrap();

        let raw = fs::read(&p).unwrap();
        assert!(raw.starts_with(b"bplist00"));

        let (read_d, fmt) = read_plist_preserving_format(&p).unwrap();
        assert_eq!(fmt, PlistFormat::Binary);
        assert_eq!(
            read_d.get("DTXcode").and_then(Value::as_string),
            Some("2710")
        );
    }

    #[test]
    fn non_dictionary_root_plist_is_rejected() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("ArrayRoot.plist");
        Value::Array(vec![Value::String("item".into())])
            .to_file_xml(&p)
            .unwrap();
        let err = read_plist_preserving_format(&p).unwrap_err();
        assert!(err.to_string().contains("not a dictionary"));
    }

    const PROFILE_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>UUID</key>
    <string>12345678-ABCD-EF00-1122-334455667788</string>
    <key>TeamName</key>
    <string>XCLoom Engineering</string>
</dict>
</plist>"#;

    fn assert_fixture_profile(parsed: &Dictionary) {
        assert_eq!(
            parsed.get("UUID").and_then(Value::as_string),
            Some("12345678-ABCD-EF00-1122-334455667788")
        );
        assert_eq!(
            parsed.get("TeamName").and_then(Value::as_string),
            Some("XCLoom Engineering")
        );
    }

    #[test]
    fn extract_cms_plist_reads_signed_content_in_der_and_ber() {
        let der = xcloom_test_support::cms_signed_data(PROFILE_XML);
        assert_fixture_profile(&extract_cms_plist(&der).unwrap());

        // The same envelope as Apple's CMSEncoder writes it: indefinite lengths throughout and
        // eContent as a constructed OCTET STRING split into two segments.
        let (head, tail) = PROFILE_XML.split_at(100);
        let segment = |bytes: &[u8]| {
            let len = u8::try_from(bytes.len()).unwrap();
            let mut out = if len < 0x80 {
                vec![0x04, len]
            } else {
                vec![0x04, 0x81, len]
            };
            out.extend_from_slice(bytes);
            out
        };
        let mut ber = b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02\xa0\x80".to_vec();
        ber.extend_from_slice(b"\x30\x80\x02\x01\x01\x31\x00");
        ber.extend_from_slice(
            b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x80\x24\x80",
        );
        ber.extend_from_slice(&segment(head));
        ber.extend_from_slice(&segment(tail));
        ber.extend_from_slice(b"\x00\x00\x00\x00\x00\x00"); // OCTET STRING, [0], encapContentInfo
        ber.extend_from_slice(b"\x31\x00\x00\x00\x00\x00\x00\x00"); // signerInfos, SignedData, [0], ContentInfo
        assert_fixture_profile(&extract_cms_plist(&ber).unwrap());
    }

    #[test]
    fn extract_cms_plist_rejects_bytes_that_are_not_a_signed_data_envelope() {
        // XML with junk around it is not a profile; the old byte scan accepted it.
        let mut carved = vec![0x30, 0x82, 0x04, 0x10, 0x06, 0x09, 0x2a, 0x86];
        carved.extend_from_slice(PROFILE_XML);
        assert!(extract_cms_plist(&carved).is_err());
        assert!(extract_cms_plist(&[0x30, 0x03, 0x01, 0x01, 0xff]).is_err());
        assert!(extract_cms_plist(b"\x30\x80<?xml version=\"1.0\"?><plist><dict>").is_err());
        let not_a_dict = xcloom_test_support::cms_signed_data(
            br#"<?xml version="1.0"?><plist version="1.0"><array/></plist>"#,
        );
        assert!(extract_cms_plist(&not_a_dict).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_plist_with_format_replaces_symlink_atomically_without_mutating_target() {
        let td = tempfile::tempdir().unwrap();
        let victim = td.path().join("OriginalSourceInfo.plist");
        let mut orig_dict = Dictionary::new();
        orig_dict.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.prod.untouched".into()),
        );
        write_plist_with_format(&victim, &orig_dict, PlistFormat::Xml).unwrap();
        let victim_before = fs::read(&victim).unwrap();

        let symlink_plist = td.path().join("ClonedInfo.plist");
        std::os::unix::fs::symlink(&victim, &symlink_plist).unwrap();
        assert!(fs::symlink_metadata(&symlink_plist)
            .unwrap()
            .file_type()
            .is_symlink());

        let mut mutated_dict = Dictionary::new();
        mutated_dict.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.prod.untouched.dev".into()),
        );
        write_plist_with_format(&symlink_plist, &mutated_dict, PlistFormat::Binary).unwrap();

        // Symlink itself is replaced by an independent regular file; original target is 100% untouched!
        assert!(!fs::symlink_metadata(&symlink_plist)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&victim).unwrap(), victim_before);
        let (cloned_read, cloned_fmt) = read_plist_preserving_format(&symlink_plist).unwrap();
        assert_eq!(cloned_fmt, PlistFormat::Binary);
        assert_eq!(
            cloned_read
                .get("CFBundleIdentifier")
                .and_then(Value::as_string),
            Some("com.prod.untouched.dev")
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_plist_xml_and_binary_dictionary_roundtrip(
            bundle_id in "[a-z]{2,6}\\.[a-z]{2,8}\\.[a-z]{2,8}",
            build_num in "[0-9]{12}",
            is_binary in proptest::bool::ANY,
        ) {
            let td = tempfile::tempdir().unwrap();
            let p = td.path().join("Roundtrip.plist");
            let mut d = Dictionary::new();
            d.insert("CFBundleIdentifier".into(), Value::String(bundle_id.clone()));
            d.insert("CFBundleVersion".into(), Value::String(build_num.clone()));
            let fmt = if is_binary { PlistFormat::Binary } else { PlistFormat::Xml };
            write_plist_with_format(&p, &d, fmt).unwrap();

            let (out_d, out_fmt) = read_plist_preserving_format(&p).unwrap();
            proptest::prop_assert_eq!(out_fmt, fmt);
            proptest::prop_assert_eq!(
                out_d.get("CFBundleIdentifier").and_then(Value::as_string),
                Some(bundle_id.as_str())
            );
            proptest::prop_assert_eq!(
                out_d.get("CFBundleVersion").and_then(Value::as_string),
                Some(build_num.as_str())
            );
        }
    }

    #[test]
    fn diff_plist_values_handles_nan_bit_equality_fractional_dates_and_exact_key_paths() {
        let mut exp = Dictionary::new();
        exp.insert("nan_val".into(), Value::Real(f64::NAN));
        exp.insert("pi".into(), Value::Real(std::f64::consts::PI));
        let d_half = plist::Date::from(
            std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_234_567_890_500),
        );
        let d_zero = plist::Date::from(
            std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_234_567_890_000),
        );
        let mut nested = Dictionary::new();
        nested.insert("when".into(), Value::Date(d_half));
        nested.insert("tag".into(), Value::String("alpha".into()));
        exp.insert("nested".into(), Value::Dictionary(nested.clone()));

        let act_equal = exp.clone();
        assert_eq!(
            diff_plist_values(
                &Value::Dictionary(exp.clone()),
                &Value::Dictionary(act_equal),
                ""
            ),
            None,
            "identical plist containing Double.nan and fractional Date must compare equal"
        );

        // Fractional-second Date mismatch must report exact nested key path `nested.when`.
        let mut act_trunc = exp.clone();
        let mut nested_trunc = nested.clone();
        nested_trunc.insert("when".into(), Value::Date(d_zero));
        act_trunc.insert("nested".into(), Value::Dictionary(nested_trunc));
        let diff_date = diff_plist_values(
            &Value::Dictionary(exp.clone()),
            &Value::Dictionary(act_trunc),
            "",
        )
        .expect("Date 0.5s vs 0.0s must mismatch");
        assert!(
            diff_date.contains("nested.when") && diff_date.contains(".500000000"),
            "expected exact key path and sub-second detail, got: {diff_date}"
        );

        // Wrong string value reports exact key path `nested.tag`.
        let mut act_wrong = exp.clone();
        let mut nested_wrong = nested;
        nested_wrong.insert("tag".into(), Value::String("beta".into()));
        act_wrong.insert("nested".into(), Value::Dictionary(nested_wrong));
        let diff_str =
            diff_plist_values(&Value::Dictionary(exp), &Value::Dictionary(act_wrong), "")
                .expect("string value change must mismatch");
        assert!(
            diff_str.contains("nested.tag")
                && diff_str.contains("alpha")
                && diff_str.contains("beta"),
            "expected exact key path and expected/actual values, got: {diff_str}"
        );
    }
}
