use super::*;
use std::fs;
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

#[test]
fn dir_tree_content_digest_ignores_mtime_and_detects_byte_changes() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("App.app");
    fs::create_dir_all(root.join("_CodeSignature")).unwrap();
    fs::write(root.join("App"), b"exec-v1").unwrap();
    fs::write(root.join("GitBranch.txt"), b"main\n").unwrap();
    fs::write(root.join("_CodeSignature/CodeResources"), b"sig-v1").unwrap();
    let sc = StatHashCache::in_memory();

    let d1 = dir_tree_content_digest_excluding(&root, &["App", "_CodeSignature"], &sc);
    // Changing excluded files or rewriting identical bytes must preserve digest.
    fs::write(root.join("App"), b"exec-v2").unwrap();
    fs::write(root.join("_CodeSignature/CodeResources"), b"sig-v2").unwrap();
    fs::write(root.join("GitBranch.txt"), b"main\n").unwrap();
    let d2 = dir_tree_content_digest_excluding(&root, &["App", "_CodeSignature"], &sc);
    assert_eq!(d1, d2);

    // Changing non-excluded content must invalidate digest.
    fs::write(root.join("GitBranch.txt"), b"feat/branch\n").unwrap();
    let d3 = dir_tree_content_digest_excluding(&root, &["App", "_CodeSignature"], &sc);
    assert_ne!(d1, d3);
}

#[test]
fn script_text_memoizability_allows_deterministic_and_rejects_clock_or_network() {
    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("scripts")).unwrap();
    fs::write(
        td.path().join("scripts/sync_loc.sh"),
        "#!/bin/bash\n# Update Localizations\nxcrun --sdk macosx swiftc main.swift -o out\n",
    )
    .unwrap();
    fs::write(
        td.path().join("scripts/stamp_time.sh"),
        "#!/bin/bash\n_ts=$(date +%s)\necho $_ts\n",
    )
    .unwrap();
    // Word-boundary check: "Update" contains "date" as a substring and must still be allowed.
    assert!(script_text_is_memoizable(
        "\"$SRCROOT/scripts/sync_loc.sh\" \"$SRCROOT\"\n",
        td.path()
    ));
    assert!(!script_text_is_memoizable(
        "\"${SRCROOT}/scripts/stamp_time.sh\"\n",
        td.path()
    ));
    assert!(!script_text_is_memoizable("echo $(uuidgen)\n", td.path()));
}

#[cfg(target_os = "macos")]
fn shared_join_stub_path() -> &'static Path {
    use std::sync::OnceLock;

    // Pre-cached immutable stub for compiled `swift` script output so hard-linking it into
    // `tool_cas/swift-script/<key>` reuses one already-scanned inode instead of paying a fresh
    // macOS `syspolicyd` scan on every test run.
    static SHARED: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    &SHARED
        .get_or_init(|| {
            let td = tempfile::tempdir().expect("shared join stub tempdir");
            let p = td.path().join("join_stub.sh");
            xcloom_test_support::link_cached_immutable_stub(
                &p,
                "#!/bin/dash\nIFS=,\nprintf '%s\\n' \"$*\"\n",
            );
            (td, p)
        })
        .1
}

#[cfg(target_os = "macos")]
fn shared_fake_xcrun_path() -> &'static Path {
    use std::sync::OnceLock;

    // Share a single content-cached fake `xcrun` script across all 3 unit tests and across
    // repeated `cargo test` runs so macOS EndpointSecurity does not rescan a fresh tempdir
    // script (~360 ms) on every run. Each test passes its own `XCLOOM_TEST_CALLS_LOG`.
    static SHARED: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    &SHARED
        .get_or_init(|| {
            let td = tempfile::tempdir().expect("shared fake_xcrun tempdir");
            let fake_xcrun = td.path().join("fake_xcrun.sh");
            xcloom_test_support::write_cached_stub_script(
                &fake_xcrun,
                r#"#!/bin/sh
set -eu
[ "${1:-}" = "--sdk" ] && shift 2
tool="$1"
shift
printf '%s\n' "$tool" >> "$XCLOOM_TEST_CALLS_LOG"
case "$tool" in
  swiftc)
    out=""
    src=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "-o" ]; then
        out="$2"
        shift 2
      elif [ "$1" = "-module-cache-path" ]; then
        shift 2
      elif [ "$1" = "-Onone" ] || [ "$1" = "-O" ]; then
        shift
      else
        src="$1"
        shift
      fi
    done
    if grep -q 'joined(separator: ",")' "$src"; then
      if [ -n "${XCLOOM_TEST_JOIN_STUB:-}" ] && ln -f "$XCLOOM_TEST_JOIN_STUB" "$out" 2>/dev/null; then
        :
      else
        printf '#!/bin/dash\nIFS=,\nprintf "%%s\\n" "$*"\n' > "$out"
        chmod 0755 "$out"
      fi
    else
      msg=$(sed -n 's/.*print("\(.*\)").*/\1/p' "$src" | head -n 1)
      printf '#!/bin/sh\nprintf "%s\\n"\n' "$msg" > "$out"
      chmod 0755 "$out"
    fi
    ;;
  swift)
    script="$1"
    shift
    if grep -q 'joined(separator: ",")' "$script"; then
      IFS=,
      printf '%s\n' "$*"
    fi
    ;;
  extractLocStrings)
    routine=""
    out_dir=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -s) routine="$2"; shift 2 ;;
        -o) out_dir="$2"; shift 2 ;;
        *) break ;;
      esac
    done
    out_file="$out_dir/Localizable.strings"
    sed -n "s/.*${routine}(\"\\([^\"]*\\)\".*/\"\\1\" = \"\\1\";/p" "$@" > "$out_file"
    ;;
  *)
    exit 99
    ;;
esac
"#,
            );
            (td, fake_xcrun)
        })
        .1
}

#[cfg(target_os = "macos")]
fn write_fake_xcrun(td: &Path) -> (PathBuf, PathBuf) {
    (
        shared_fake_xcrun_path().to_path_buf(),
        td.join("real_xcrun_calls.log"),
    )
}

#[cfg(target_os = "macos")]
fn count_fake_xcrun_calls(calls_log: &Path, tool: &str) -> usize {
    fs::read_to_string(calls_log)
        .unwrap_or_default()
        .lines()
        .filter(|l| *l == tool)
        .count()
}

#[cfg(target_os = "macos")]
#[test]
fn xcrun_shim_caches_host_swiftc_soundly() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    let shim_xcrun = ensure_script_xcrun_shim(&cache_dir)
        .expect("shim created")
        .join("xcrun");
    assert_eq!(
        fs::metadata(&shim_xcrun).unwrap().permissions().mode() & 0o111,
        0o111,
        "shim script must be executable"
    );
    let tool_cas = cache_dir.join("script-tool-cas");
    let (fake_xcrun, calls_log) = write_fake_xcrun(td.path());

    let src_swift = td.path().join("hello.swift");
    fs::write(&src_swift, "print(\"hello-shim\")\n").unwrap();
    let out1 = td.path().join("bin1");
    let out2 = td.path().join("bin2");
    for out in [&out1, &out2] {
        // Invoke via `/usr/bin/python3 <shim>` to run the exact materialized shim script
        // without triggering macOS EndpointSecurity first-exec scans on fresh tempdir files.
        let st = Command::new("/usr/bin/python3")
            .arg(&shim_xcrun)
            .args([
                "--sdk",
                "macosx",
                "swiftc",
                "-Onone",
                src_swift.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .env("XCLOOM_SCRIPT_TOOL_CAS", &tool_cas)
            .env("XCLOOM_REAL_XCRUN", &fake_xcrun)
            .env("XCLOOM_TOOLCHAIN_BUILD", "TESTBUILD")
            .env("XCLOOM_TEST_CALLS_LOG", &calls_log)
            .status()
            .unwrap();
        assert!(st.success(), "shim swiftc failed");
        assert_eq!(
            fs::metadata(out).unwrap().permissions().mode() & 0o111,
            0o111,
            "cached swiftc output must be executable"
        );
        let run = Command::new("/bin/sh").arg(out).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "hello-shim");
    }
    assert!(tool_cas.join("swiftc-host").is_dir());
    assert_eq!(
        count_fake_xcrun_calls(&calls_log, "swiftc"),
        1,
        "second swiftc call must hit CAS"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn xcrun_shim_caches_swift_script_soundly() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    let shim_xcrun = ensure_script_xcrun_shim(&cache_dir)
        .expect("shim created")
        .join("xcrun");
    let tool_cas = cache_dir.join("script-tool-cas");
    let (fake_xcrun, calls_log) = write_fake_xcrun(td.path());

    let script_swift = td.path().join("echo_arg.swift");
    fs::write(
        &script_swift,
        "import Foundation\nprint(CommandLine.arguments.dropFirst().joined(separator: \",\"))\n",
    )
    .unwrap();
    for _ in 0..2 {
        let run = Command::new("/usr/bin/python3")
            .arg(&shim_xcrun)
            .args([
                "--sdk",
                "macosx",
                "swift",
                script_swift.to_str().unwrap(),
                "alpha",
                "beta",
            ])
            .env("XCLOOM_SCRIPT_TOOL_CAS", &tool_cas)
            .env("XCLOOM_REAL_XCRUN", &fake_xcrun)
            .env("XCLOOM_TOOLCHAIN_BUILD", "TESTBUILD")
            .env("XCLOOM_TEST_CALLS_LOG", &calls_log)
            .env("XCLOOM_TEST_JOIN_STUB", shared_join_stub_path())
            .output()
            .unwrap();
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "alpha,beta");
    }
    assert!(tool_cas.join("swift-script").is_dir());
    assert_eq!(
        count_fake_xcrun_calls(&calls_log, "swiftc"),
        1,
        "second swift script run must reuse cached compiled binary"
    );
    assert_eq!(count_fake_xcrun_calls(&calls_log, "swift"), 0);
}

#[cfg(target_os = "macos")]
#[test]
fn xcrun_shim_caches_extractlocstrings_soundly() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    let shim_xcrun = ensure_script_xcrun_shim(&cache_dir)
        .expect("shim created")
        .join("xcrun");
    let tool_cas = cache_dir.join("script-tool-cas");
    let (fake_xcrun, calls_log) = write_fake_xcrun(td.path());

    let src_dir = td.path().join("loc_src");
    let loc_out = td.path().join("loc_out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&loc_out).unwrap();
    let mut files = Vec::new();
    for i in 0..18 {
        let p = src_dir.join(format!("File{i:02}.swift"));
        if i == 0 {
            fs::write(
                    &p,
                    "import Foundation\nfunc greet() -> String { return CustomLoc(\"k_one\", comment: \"c1\") }\n",
                )
                .unwrap();
        } else {
            fs::write(&p, format!("let v{i} = {i}\n")).unwrap();
        }
        files.push(p);
    }
    let run_extract = || {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.arg(&shim_xcrun).args([
            "extractLocStrings",
            "-s",
            "CustomLoc",
            "-o",
            loc_out.to_str().unwrap(),
        ]);
        for f in &files {
            cmd.arg(f);
        }
        let st = cmd
            .env("XCLOOM_SCRIPT_TOOL_CAS", &tool_cas)
            .env("XCLOOM_REAL_XCRUN", &fake_xcrun)
            .env("XCLOOM_TOOLCHAIN_BUILD", "TESTBUILD")
            .env("XCLOOM_TEST_CALLS_LOG", &calls_log)
            .status()
            .unwrap();
        assert!(st.success(), "extractLocStrings failed");
    };

    run_extract();
    let out_strings = loc_out.join("Localizable.strings");
    assert!(fs::read_to_string(&out_strings)
        .unwrap()
        .contains("\"k_one\""));
    assert_eq!(count_fake_xcrun_calls(&calls_log, "extractLocStrings"), 1);

    // Non-localized 1-line additive edit must preserve cached output cleanly.
    fs::write(
            &files[0],
            "import Foundation\nfunc greet() -> String { return CustomLoc(\"k_one\", comment: \"c1\") }\npublic enum Marker { static let x = 1 }\n",
        )
        .unwrap();
    fs::remove_file(&out_strings).unwrap();
    run_extract();
    assert!(fs::read_to_string(&out_strings)
        .unwrap()
        .contains("\"k_one\""));
    assert_eq!(
        count_fake_xcrun_calls(&calls_log, "extractLocStrings"),
        1,
        "non-localized edit must hit extractLocStrings CAS"
    );

    // Editing an actual CustomLoc call MUST invalidate cache and extract the new key!
    fs::write(
            &files[0],
            "import Foundation\nfunc greet() -> String { return CustomLoc(\"k_two\", comment: \"c2\") }\n",
        )
        .unwrap();
    run_extract();
    let updated = fs::read_to_string(&out_strings).unwrap();
    assert!(updated.contains("\"k_two\""), "expected k_two in {updated}");
    assert!(
        !updated.contains("\"k_one\""),
        "stale k_one remained in {updated}"
    );
    assert_eq!(
        count_fake_xcrun_calls(&calls_log, "extractLocStrings"),
        2,
        "localized edit must invalidate extractLocStrings CAS"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn xcrun_shim_real_apple_toolchain_oracle() {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle test requires /usr/bin/xcrun"
    );
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    let shim_dir = ensure_script_xcrun_shim(&cache_dir).expect("shim created");
    let shim_xcrun = shim_dir.join("xcrun");
    let tool_cas = cache_dir.join("script-tool-cas");

    // 1. Real `xcrun --sdk macosx swiftc` caching across two output paths.
    let src_swift = td.path().join("hello.swift");
    fs::write(&src_swift, "print(\"hello-shim\")\n").unwrap();
    let out1 = td.path().join("bin1");
    let out2 = td.path().join("bin2");
    for out in [&out1, &out2] {
        let st = Command::new(&shim_xcrun)
            .args([
                "--sdk",
                "macosx",
                "swiftc",
                "-Onone",
                src_swift.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .env("XCLOOM_SCRIPT_TOOL_CAS", &tool_cas)
            .env("XCLOOM_REAL_XCRUN", "/usr/bin/xcrun")
            .env("XCLOOM_TOOLCHAIN_BUILD", "TESTBUILD")
            .status()
            .unwrap();
        assert!(st.success(), "real swiftc via shim failed");
        let run = Command::new(out).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "hello-shim");
    }
    assert!(tool_cas.join("swiftc-host").is_dir());

    // 2. Real `xcrun --sdk macosx swift <script.swift>` compiled caching + argument passing.
    let script_swift = td.path().join("echo_arg.swift");
    fs::write(
        &script_swift,
        "import Foundation\nprint(CommandLine.arguments.dropFirst().joined(separator: \",\"))\n",
    )
    .unwrap();
    for _ in 0..2 {
        let run = Command::new(&shim_xcrun)
            .args([
                "--sdk",
                "macosx",
                "swift",
                script_swift.to_str().unwrap(),
                "alpha",
                "beta",
            ])
            .env("XCLOOM_SCRIPT_TOOL_CAS", &tool_cas)
            .env("XCLOOM_REAL_XCRUN", "/usr/bin/xcrun")
            .env("XCLOOM_TOOLCHAIN_BUILD", "TESTBUILD")
            .output()
            .unwrap();
        assert!(run.status.success(), "real swift script via shim failed");
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "alpha,beta");
    }
    assert!(tool_cas.join("swift-script").is_dir());

    // 3. Real `xcrun extractLocStrings` routine-call invariance + invalidation on localized edit.
    let src_dir = td.path().join("loc_src");
    let loc_out = td.path().join("loc_out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&loc_out).unwrap();
    let mut files = Vec::new();
    for i in 0..18 {
        let p = src_dir.join(format!("File{i:02}.swift"));
        if i == 0 {
            fs::write(
                    &p,
                    "import Foundation\nfunc greet() -> String { return CustomLoc(\"k_one\", comment: \"c1\") }\n",
                )
                .unwrap();
        } else {
            fs::write(&p, format!("let v{i} = {i}\n")).unwrap();
        }
        files.push(p);
    }
    let run_extract = || {
        let mut cmd = Command::new(&shim_xcrun);
        cmd.args([
            "extractLocStrings",
            "-s",
            "CustomLoc",
            "-o",
            loc_out.to_str().unwrap(),
        ]);
        for f in &files {
            cmd.arg(f);
        }
        let st = cmd
            .env("XCLOOM_SCRIPT_TOOL_CAS", &tool_cas)
            .env("XCLOOM_REAL_XCRUN", "/usr/bin/xcrun")
            .env("XCLOOM_TOOLCHAIN_BUILD", "TESTBUILD")
            .status()
            .unwrap();
        assert!(st.success(), "real extractLocStrings via shim failed");
    };
    let read_strings_utf16 = |p: &Path| -> String {
        let raw = fs::read(p).unwrap();
        if raw.starts_with(&[0xFF, 0xFE]) {
            let u16s: Vec<u16> = raw[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            String::from_utf16_lossy(&u16s)
        } else if raw.starts_with(&[0xFE, 0xFF]) {
            let u16s: Vec<u16> = raw[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            String::from_utf8_lossy(&raw).into_owned()
        }
    };

    run_extract();
    let out_strings = loc_out.join("Localizable.strings");
    assert!(read_strings_utf16(&out_strings).contains("\"k_one\""));

    fs::write(
            &files[0],
            "import Foundation\nfunc greet() -> String { return CustomLoc(\"k_one\", comment: \"c1\") }\npublic enum Marker { static let x = 1 }\n",
        )
        .unwrap();
    fs::remove_file(&out_strings).unwrap();
    run_extract();
    assert!(read_strings_utf16(&out_strings).contains("\"k_one\""));

    fs::write(
            &files[0],
            "import Foundation\nfunc greet() -> String { return CustomLoc(\"k_two\", comment: \"c2\") }\n",
        )
        .unwrap();
    run_extract();
    let updated = read_strings_utf16(&out_strings);
    assert!(updated.contains("\"k_two\""), "expected k_two in {updated}");
    assert!(
        !updated.contains("\"k_one\""),
        "stale k_one remained in {updated}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn populate_direct_bundle_resources_runs_independent_compilers_concurrently_and_deterministically()
{
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    fs::create_dir_all(&src).unwrap();

    // Create independent resource inputs: 2 xibs, 1 metal shader, 1 CoreData model, 1 xcstrings.
    let xib_a = src.join("Alpha.xib");
    let xib_b = src.join("Beta.xib");
    let shader = src.join("Shader.metal");
    let model = src.join("Data.xcdatamodel");
    let xcstrings = src.join("Localizable.xcstrings");
    fs::write(&xib_a, b"<xib>alpha</xib>").unwrap();
    fs::write(&xib_b, b"<xib>beta</xib>").unwrap();
    fs::write(&shader, b"kernel void main0() {}").unwrap();
    fs::write(&model, b"<model/>").unwrap();
    fs::write(
        &xcstrings,
        r#"{"sourceLanguage":"en","version":"1.0","strings":{"hello":{"localizations":{"en":{"stringUnit":{"state":"translated","value":"Hello"}}}}}}"#,
    )
    .unwrap();

    // Stub tools that record overlap via rendezvous marker files when invoked concurrently.
    let rendezvous_dir = td.path().join("rendezvous");
    fs::create_dir_all(&rendezvous_dir).unwrap();
    let fake_ibtool = td.path().join("fake-ibtool.sh");
    let fake_metal = td.path().join("fake-metal.sh");
    let fake_momc = td.path().join("fake-momc.sh");

    xcloom_test_support::write_cached_stub_script(
        &fake_ibtool,
        &format!(
            r#"#!/bin/sh
set -eu
out_dir=""
inp=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--compilation-directory" ]; then
    out_dir="$2"
    shift 2
  else
    inp="$1"
    shift
  fi
done
base=$(basename "$inp" .xib)
: > "{rv}/started.ibtool.$base"
i=0
while [ "$i" -lt 40 ]; do
  if [ -f "{rv}/started.metal" ] || [ -f "{rv}/started.momc" ]; then
    : > "{rv}/overlap.observed"
    break
  fi
  sleep 0.02
  i=$((i + 1))
done
printf 'nib-%s' "$base" > "$out_dir/$base.nib"
"#,
            rv = rendezvous_dir.display()
        ),
    );
    xcloom_test_support::write_cached_stub_script(
        &fake_metal,
        &format!(
            r#"#!/bin/sh
set -eu
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
  else
    shift
  fi
done
: > "{rv}/started.metal"
i=0
while [ "$i" -lt 40 ]; do
  if [ -f "{rv}/started.momc" ] || [ -f "{rv}/started.ibtool.Alpha" ]; then
    : > "{rv}/overlap.observed"
    break
  fi
  sleep 0.02
  i=$((i + 1))
done
printf 'metallib-bytes' > "$out"
"#,
            rv = rendezvous_dir.display()
        ),
    );
    xcloom_test_support::write_cached_stub_script(
        &fake_momc,
        &format!(
            r#"#!/bin/sh
set -eu
out=""
for arg in "$@"; do
  out="$arg"
done
: > "{rv}/started.momc"
i=0
while [ "$i" -lt 40 ]; do
  if [ -f "{rv}/started.metal" ] || [ -f "{rv}/started.ibtool.Alpha" ]; then
    : > "{rv}/overlap.observed"
    break
  fi
  sleep 0.02
  i=$((i + 1))
done
printf 'mom-bytes' > "$out"
"#,
            rv = rendezvous_dir.display()
        ),
    );

    let mut tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    tc.ibtool_bin = Some(fake_ibtool);
    tc.metal_bin = Some(fake_metal);
    tc.momc_bin = Some(fake_momc);
    tc.xcstringstool_bin = None;

    let target = crate::ResolvedPbxTarget {
        id: "T_PAR_RES".into(),
        name: "ParRes".into(),
        product_name: "ParRes".into(),
        module_name: "ParRes".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.parres".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: Some("17.0".into()),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: vec![crate::PbxResourceItem::XcStrings(xcstrings)],
        interface_builder_files: vec![xib_a, xib_b],
        metal_sources: vec![shader],
        icon_bundles: Vec::new(),
        core_data_models: vec![model],
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };

    // 1. Parallel run with CoreBudget::new(4): must overlap concurrently and populate all outputs.
    let cas_par = td.path().join("cas-par");
    let mc_par = td.path().join("mc-par");
    let bundle_par = td.path().join("AppPar.app");
    fs::create_dir_all(&cas_par).unwrap();
    fs::create_dir_all(&mc_par).unwrap();
    let sc_par = StatHashCache::in_memory();
    let hdr_par = Mutex::new(BTreeMap::new());
    let counters_par = CasCounters::default();
    let budget_par = CoreBudget::new(4);
    let ctx_par = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cas_par,
        global_cache_dir: None,
        shared_module_cache: &mc_par,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &sc_par,
        hdr_dir_cache: &hdr_par,
        budget: Some(&budget_par),
        pcm_gate: None,
        counters: &counters_par,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    populate_direct_bundle_resources(
        &target,
        &src,
        &bundle_par,
        "17.0",
        &["iphone".into()],
        "en",
        &ctx_par,
    )
    .unwrap();
    assert!(
        rendezvous_dir.join("overlap.observed").is_file(),
        "expected independent resource compilers (ibtool/metal/momc) to execute concurrently"
    );
    assert_eq!(
        fs::read(bundle_par.join("Alpha.nib")).unwrap(),
        b"nib-Alpha"
    );
    assert_eq!(fs::read(bundle_par.join("Beta.nib")).unwrap(), b"nib-Beta");
    assert_eq!(
        fs::read(bundle_par.join("default.metallib")).unwrap(),
        b"metallib-bytes"
    );
    assert_eq!(fs::read(bundle_par.join("Data.mom")).unwrap(), b"mom-bytes");
    assert!(bundle_par.join("en.lproj/Localizable.strings").is_file());

    // 2. Single-core CoreBudget::new(1): must not deadlock and must match parallel outputs byte-for-byte.
    let cas_seq = td.path().join("cas-seq");
    let mc_seq = td.path().join("mc-seq");
    let bundle_seq = td.path().join("AppSeq.app");
    fs::create_dir_all(&cas_seq).unwrap();
    fs::create_dir_all(&mc_seq).unwrap();
    let sc_seq = StatHashCache::in_memory();
    let hdr_seq = Mutex::new(BTreeMap::new());
    let counters_seq = CasCounters::default();
    let budget_seq = CoreBudget::new(1);
    let ctx_seq = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cas_seq,
        global_cache_dir: None,
        shared_module_cache: &mc_seq,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &sc_seq,
        hdr_dir_cache: &hdr_seq,
        budget: Some(&budget_seq),
        pcm_gate: None,
        counters: &counters_seq,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    populate_direct_bundle_resources(
        &target,
        &src,
        &bundle_seq,
        "17.0",
        &["iphone".into()],
        "en",
        &ctx_seq,
    )
    .unwrap();
    assert_eq!(
        dir_tree_content_digest_excluding(&bundle_par, &[], &sc_par),
        dir_tree_content_digest_excluding(&bundle_seq, &[], &sc_seq),
        "parallel and single-core resource compilation must produce identical bundle trees"
    );

    // 3. Concurrent `ensure_script_xcrun_shim` calls must never collide on temp filenames.
    let shim_cache = td.path().join("concurrent-shim");
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for _ in 0..8 {
            let b = &barrier;
            let c = &shim_cache;
            s.spawn(move || {
                b.wait();
                let dir = ensure_script_xcrun_shim(c).expect("shim creation must succeed");
                assert!(dir.join("xcrun").is_file());
            });
        }
    });
}
