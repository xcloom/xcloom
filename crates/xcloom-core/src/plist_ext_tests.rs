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
    ber.extend_from_slice(b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x80\x24\x80");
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
    let diff_str = diff_plist_values(&Value::Dictionary(exp), &Value::Dictionary(act_wrong), "")
        .expect("string value change must mismatch");
    assert!(
        diff_str.contains("nested.tag") && diff_str.contains("alpha") && diff_str.contains("beta"),
        "expected exact key path and expected/actual values, got: {diff_str}"
    );
}
