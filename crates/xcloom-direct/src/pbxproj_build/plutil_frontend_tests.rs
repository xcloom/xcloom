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

#[cfg(unix)]
#[test]
fn pbxproj_file_fallback_rejects_fifo_and_oversized() {
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let fifo = td.path().join("fifo.pbxproj");
    mkfifo(&fifo);

    let fp = fifo.clone();
    let err = hang_guard(
        Duration::from_secs(30),
        "parse_pbxproj_file_with_plutil_fallback on FIFO",
        move || parse_pbxproj_file_with_plutil_fallback(&fp, None).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        err.contains("refusing non-regular project.pbxproj"),
        "{err}"
    );

    let big = td.path().join("big.pbxproj");
    fs::File::create(&big)
        .unwrap()
        .set_len((MAX_PBXPROJ_BYTES as u64) + 1)
        .unwrap();
    let big_err = format!(
        "{:#}",
        parse_pbxproj_file_with_plutil_fallback(&big, None).unwrap_err()
    );
    assert!(
        big_err.contains("refusing oversized project.pbxproj"),
        "{big_err}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn plutil_pipes_already_read_bytes_via_stdin_without_reopening_path() {
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cas");
    // Point `pbxproj_path` at a live FIFO with no writer: if `plutil` ever reopened the
    // filesystem path instead of reading `raw_bytes` from stdin, it would hang or fail.
    let fifo_path = td.path().join("toctou.pbxproj");
    mkfifo(&fifo_path);

    let xml_pbx = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>archiveVersion</key><string>1</string>
    <key>objectVersion</key><string>56</string>
    <key>rootObject</key><string>STDIN_PROJ</string>
    <key>objects</key>
    <dict>
        <key>STDIN_PROJ</key>
        <dict>
            <key>isa</key><string>PBXProject</string>
            <key>targets</key><array/>
        </dict>
    </dict>
</dict>
</plist>
"#;
    let fp = fifo_path.clone();
    let cp = cache.clone();
    let (pbx, hit) = hang_guard(
        Duration::from_secs(30),
        "parse_pbxproj_via_plutil_cached_bytes on FIFO path with XML bytes",
        move || parse_pbxproj_via_plutil_cached_bytes(&fp, xml_pbx, Some(&cp)),
    )
    .expect("plutil must parse piped XML bytes without reopening pbxproj_path");
    assert!(!hit);
    assert_eq!(pbx.get_str("rootObject"), Some("STDIN_PROJ"));

    // Also exercise binary1 plist bytes (non-UTF-8) piped via stdin against the same FIFO path.
    let xml_tmp = td.path().join("src.xml.pbxproj");
    let bin_tmp = td.path().join("src.bin.pbxproj");
    fs::write(&xml_tmp, xml_pbx).unwrap();
    let status = Command::new(PLUTIL_BIN)
        .args(["-convert", "binary1", "-o"])
        .arg(&bin_tmp)
        .arg(&xml_tmp)
        .status()
        .unwrap();
    assert!(status.success());
    let bin_bytes = fs::read(&bin_tmp).unwrap();
    assert!(bin_bytes.starts_with(b"bplist00"));

    let fp2 = fifo_path.clone();
    let cp2 = cache.clone();
    let (bin_pbx, bin_hit) = hang_guard(
        Duration::from_secs(30),
        "parse_pbxproj_via_plutil_cached_bytes on FIFO path with binary1 bytes",
        move || parse_pbxproj_via_plutil_cached_bytes(&fp2, &bin_bytes, Some(&cp2)),
    )
    .expect("plutil must parse piped binary1 bytes without reopening pbxproj_path");
    assert!(!bin_hit);
    assert_eq!(bin_pbx.get_str("rootObject"), Some("STDIN_PROJ"));

    // Malformed bytes must surface plutil's failure cleanly (not hang or mask stderr).
    let fp3 = fifo_path.clone();
    let bad_err = hang_guard(
        Duration::from_secs(30),
        "parse_pbxproj_via_plutil_cached_bytes on malformed bytes",
        move || {
            parse_pbxproj_via_plutil_cached_bytes(&fp3, b"not a valid plist {{{", None)
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        bad_err.contains("plutil -convert json failed"),
        "expected plutil stderr failure, got: {bad_err}"
    );
}
