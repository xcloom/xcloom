use super::*;
#[cfg(target_os = "macos")]
use crate::direct_macos::core_budget::CoreBudget;
use crate::direct_macos::keys::CasCounters;
use crate::direct_macos::parse_os_version_strict;
#[cfg(feature = "oracle-tests")]
use crate::direct_macos::toolchain::probe_macos_direct_toolchain;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::Mutex;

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
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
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

#[test]
fn split_shell_path_handles_embedded_flags_and_existing_paths() {
    let td = tempfile::tempdir().unwrap();
    let spaced_sh = td.path().join("my custom shell");
    fs::write(&spaced_sh, "#!/bin/sh\n").unwrap();
    let rel_dir = td.path().join("tools");
    fs::create_dir_all(&rel_dir).unwrap();
    let rel_spaced = rel_dir.join("my sh");
    fs::write(&rel_spaced, "#!/bin/sh\n").unwrap();
    // A bare `sh` file sitting inside `cwd` must NOT shadow PATH lookup for `"sh"` / `"sh -e"`.
    fs::write(td.path().join("sh"), "#!/bin/sh\n").unwrap();

    assert_eq!(
        script_phases::split_shell_path("", td.path()),
        ("/bin/sh".to_string(), Vec::<String>::new())
    );
    assert_eq!(
        script_phases::split_shell_path("/bin/sh", td.path()),
        ("/bin/sh".to_string(), Vec::<String>::new())
    );
    assert_eq!(
        script_phases::split_shell_path("/bin/sh -e", td.path()),
        ("/bin/sh".to_string(), vec!["-e".to_string()])
    );
    assert_eq!(
        script_phases::split_shell_path("sh", td.path()),
        ("sh".to_string(), Vec::<String>::new())
    );
    assert_eq!(
        script_phases::split_shell_path("sh -e", td.path()),
        ("sh".to_string(), vec!["-e".to_string()])
    );
    assert_eq!(
        script_phases::split_shell_path("/bin/bash -eo pipefail", td.path()),
        (
            "/bin/bash".to_string(),
            vec!["-eo".to_string(), "pipefail".to_string()]
        )
    );
    assert_eq!(
        script_phases::split_shell_path(spaced_sh.to_str().unwrap(), td.path()),
        (spaced_sh.display().to_string(), Vec::<String>::new())
    );
    // Relative path containing `/` resolves against `cwd` (`target_src_root`) to an explicit path.
    assert_eq!(
        script_phases::split_shell_path("tools/my sh", td.path()),
        (rel_spaced.display().to_string(), Vec::<String>::new())
    );
}

#[test]
fn derive_workspace_env_matches_xcode_for_workspace_and_standalone_project() {
    let td = tempfile::tempdir().unwrap();
    let standalone = td.path().join("standalone");
    let xp = standalone.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    // Even if an unrelated `.xcworkspace` sits in the repo, building `-project Demo.xcodeproj`
    // uses the resolved project path (`<proj>/project.xcworkspace`, `<proj>`), never dir-scanning!
    fs::create_dir_all(standalone.join("Unrelated.xcworkspace")).unwrap();

    let (ws_path, ws_dir) =
        script_phases::derive_workspace_env(Some(&xp), None, Some(xp.to_str().unwrap()));
    assert_eq!(ws_path, Some(xp.join("project.xcworkspace")));
    assert_eq!(ws_dir, Some(xp.clone()));

    // Normalizes `.../Demo.xcodeproj/project.pbxproj` to its enclosing `.xcodeproj`.
    let pbxproj = xp.join("project.pbxproj");
    let (ws_path_pbx, ws_dir_pbx) =
        script_phases::derive_workspace_env(Some(&pbxproj), None, Some(pbxproj.to_str().unwrap()));
    assert_eq!(ws_path_pbx, Some(xp.join("project.xcworkspace")));
    assert_eq!(ws_dir_pbx, Some(xp.clone()));

    let with_ws = td.path().join("with_ws");
    let ws = with_ws.join("Demo.xcworkspace");
    let xp2 = with_ws.join("Demo.xcodeproj");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&xp2).unwrap();

    let (ws_path2, ws_dir2) =
        script_phases::derive_workspace_env(Some(&ws), None, Some(xp2.to_str().unwrap()));
    assert_eq!(ws_path2, Some(ws.clone()));
    assert_eq!(ws_dir2, Some(with_ws.clone()));

    // Normalizes `.../Demo.xcworkspace/contents.xcworkspacedata` to its enclosing `.xcworkspace`.
    let ws_data = ws.join("contents.xcworkspacedata");
    let (ws_path_data, ws_dir_data) =
        script_phases::derive_workspace_env(Some(&ws_data), None, Some(xp2.to_str().unwrap()));
    assert_eq!(ws_path_data, Some(ws.clone()));
    assert_eq!(ws_dir_data, Some(with_ws.clone()));

    // Directory input containing both `App.xcworkspace` and `App.xcodeproj`, resolved via
    // `detect_project_kind(&repo_dir, Auto)` (mirroring `app_build` / `tests_build`), produces
    // `WORKSPACE_PATH = <repo>/App.xcworkspace` and `WORKSPACE_DIR = <repo>`.
    let repo_dir = td.path().join("auto_repo");
    let app_ws = repo_dir.join("App.xcworkspace");
    let app_xp = repo_dir.join("App.xcodeproj");
    fs::create_dir_all(&app_ws).unwrap();
    fs::create_dir_all(&app_xp).unwrap();
    fs::write(
        app_ws.join("contents.xcworkspacedata"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Workspace version = \"1.0\"></Workspace>\n",
    )
    .unwrap();
    fs::write(app_xp.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    let (kind, resolved_project_path) = crate::pbxproj_build::detect_project_kind(
        &repo_dir,
        crate::pbxproj_build::LinuxProjectKind::Auto,
    )
    .unwrap();
    assert_eq!(kind, crate::pbxproj_build::LinuxProjectKind::XcWorkspace);
    let (ws_path_auto, ws_dir_auto) = script_phases::derive_workspace_env(
        Some(&resolved_project_path),
        None,
        Some(app_xp.to_str().unwrap()),
    );
    assert_eq!(ws_path_auto, Some(app_ws));
    assert_eq!(ws_dir_auto, Some(repo_dir));

    // When `WORKSPACE_PATH` is already set and `WORKSPACE_DIR` is unset, derive `WORKSPACE_DIR`
    // from `Path::new(WORKSPACE_PATH).parent()`.
    let custom_ws = td.path().join("nested/Custom.xcworkspace");
    let (ws_path3, ws_dir3) = script_phases::derive_workspace_env(
        Some(&xp2),
        Some(custom_ws.to_str().unwrap()),
        Some(xp2.to_str().unwrap()),
    );
    assert_eq!(ws_path3, Some(custom_ws));
    assert_eq!(ws_dir3, Some(td.path().join("nested")));

    // Non-xcodeproj/non-xcworkspace (e.g. XcodeGen project.yml) falls back to PROJECT_FILE_PATH.
    let yml = standalone.join("project.yml");
    let (ws_path4, ws_dir4) =
        script_phases::derive_workspace_env(Some(&yml), None, Some(xp.to_str().unwrap()));
    assert_eq!(ws_path4, Some(xp.join("project.xcworkspace")));
    assert_eq!(ws_dir4, Some(xp));
}

#[cfg(unix)]
#[test]
fn run_trusted_shell_script_phases_supports_shell_flags_and_non_posix_interpreters() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_dir = td.path().join("work");
    let products_dir = td.path().join("products");
    let bundle_dir = products_dir.join("Demo.app");
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mod-cache");
    for d in [&src_root, &work_dir, &bundle_dir, &cache_dir, &mod_cache] {
        fs::create_dir_all(d).unwrap();
    }
    let sh_out = td.path().join("sh-out.txt");
    let interp_out = td.path().join("interp-out.txt");
    let xp = src_root.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();

    // Portable mock non-POSIX interpreter: rejects `-c` with exit 2 and requires an existing
    // script file path as `$1`, verifying script body + `WORKSPACE_PATH` without host python3.
    // Static script body + `write_cached_stub_script` reuses a cached inode across test runs so
    // macOS `syspolicyd` does not rescan a fresh executable on every T0 run.
    let mock_interp = td.path().join("mock-interp");
    xcloom_test_support::write_cached_stub_script(
        &mock_interp,
        "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = \"-c\" ]; then exit 2; fi\nif [ ! -f \"${1:-}\" ]; then exit 3; fi\ngrep -q \"MOCK_INTERP_MARKER\" \"$1\" || exit 4\nprintf '%s' \"$WORKSPACE_PATH\" > \"$MOCK_INTERP_OUT\"\n",
    );

    let target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "DEMO".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        bundle_id: "io.xcloom.demo".into(),
        product_type: "com.apple.product-type.application".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        build_settings: BTreeMap::new(),
        sources: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        header_search_dirs: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    };

    let phases = vec![
        crate::pbxproj_build::PbxShellScriptPhase {
            name: "Sh With Flag".into(),
            shell_path: "/bin/sh -e".into(),
            shell_script: format!(
                "printf '%s' \"$WORKSPACE_DIR\" > \"{}\"\n",
                sh_out.display()
            ),
            input_paths: Vec::new(),
            output_paths: Vec::new(),
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            stage: crate::pbxproj_build::PbxScriptStage::PreResources,
            based_on_dependency_analysis: false,
            run_only_for_deployment_postprocessing: false,
        },
        crate::pbxproj_build::PbxShellScriptPhase {
            name: "Mock Non-POSIX Interpreter".into(),
            shell_path: mock_interp.display().to_string(),
            shell_script: "MOCK_INTERP_MARKER\n".into(),
            input_paths: Vec::new(),
            output_paths: Vec::new(),
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            stage: crate::pbxproj_build::PbxScriptStage::PreResources,
            based_on_dependency_analysis: false,
            run_only_for_deployment_postprocessing: false,
        },
    ];

    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let script_env = BTreeMap::from([(
        "MOCK_INTERP_OUT".to_string(),
        interp_out.display().to_string(),
    )]);
    let env = ScriptPhaseEnv {
        target: &target,
        source_root: &src_root,
        project_path: Some(&xp),
        target_work_dir: &work_dir,
        products_dir: &products_dir,
        bundle_dir: &bundle_dir,
        bundle_rel_name: "Demo.app",
        bundle_id: "io.xcloom.demo",
        configuration: "Debug",
        is_archive: false,
        tc: &tc,
        script_env: &script_env,
    };
    let res = run_trusted_shell_script_phases(
        &phases,
        crate::pbxproj_build::PbxScriptStage::PreResources,
        &env,
        &ctx,
    )
    .expect("both /bin/sh -e and mock non-POSIX interpreter script phases must succeed");
    assert!(res.any_executed);
    assert_eq!(
        fs::read_to_string(&sh_out).unwrap(),
        xp.display().to_string()
    );
    assert_eq!(
        fs::read_to_string(&interp_out).unwrap(),
        xp.join("project.xcworkspace").display().to_string()
    );

    let list_temp_scripts = || -> Vec<String> {
        let tmp_dir = work_dir.join("tmp");
        if !tmp_dir.is_dir() {
            return Vec::new();
        }
        fs::read_dir(&tmp_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("Script-") && n.ends_with(".sh"))
            .collect()
    };
    assert!(
        list_temp_scripts().is_empty(),
        "temp script files must be removed after succeeding phases"
    );

    // A failing phase must also clean up its temp script file on error.
    let failing_phases = vec![crate::pbxproj_build::PbxShellScriptPhase {
        name: "Failing Phase".into(),
        shell_path: "/bin/sh -e".into(),
        shell_script: "exit 1\n".into(),
        input_paths: Vec::new(),
        output_paths: Vec::new(),
        input_file_list_paths: Vec::new(),
        output_file_list_paths: Vec::new(),
        stage: crate::pbxproj_build::PbxScriptStage::PreResources,
        based_on_dependency_analysis: false,
        run_only_for_deployment_postprocessing: false,
    }];
    let fail_res = run_trusted_shell_script_phases(
        &failing_phases,
        crate::pbxproj_build::PbxScriptStage::PreResources,
        &env,
        &ctx,
    );
    assert!(fail_res.is_err(), "failing phase must return Err");
    assert!(
        list_temp_scripts().is_empty(),
        "temp script files must also be removed after failing phases"
    );
}

#[test]
fn trusted_host_home_expands_input_paths_while_untrusted_stays_closed() {
    let mut trusted_vars = BTreeMap::new();
    script_phases::inject_trusted_host_home(&mut trusted_vars, true, Some("/Users/dev"));
    assert_eq!(
        trusted_vars.get("HOME").map(String::as_str),
        Some("/Users/dev")
    );
    let expanded = crate::pbxproj_build::substitute_build_variables(
        "${HOME}/.configure/demo/secrets.swift",
        &trusted_vars,
    );
    assert_eq!(
        resolve_script_path(Path::new("/repo"), &expanded),
        PathBuf::from("/Users/dev/.configure/demo/secrets.swift")
    );

    // Explicit HOME already in script_env / build_settings is preserved.
    let mut preset_vars = BTreeMap::from([("HOME".into(), "/custom/home".into())]);
    script_phases::inject_trusted_host_home(&mut preset_vars, true, Some("/Users/dev"));
    assert_eq!(
        preset_vars.get("HOME").map(String::as_str),
        Some("/custom/home")
    );

    // Untrusted / sandboxed mode never injects host HOME, and relative host HOME is ignored.
    let mut untrusted_vars = BTreeMap::new();
    script_phases::inject_trusted_host_home(&mut untrusted_vars, false, Some("/Users/dev"));
    assert!(!untrusted_vars.contains_key("HOME"));
    script_phases::inject_trusted_host_home(&mut untrusted_vars, true, Some("relative/home"));
    assert!(!untrusted_vars.contains_key("HOME"));
}

#[test]
fn resolved_xcfilelist_expands_variables_strips_comments_and_collapses_parent_dirs() {
    let td = tempfile::tempdir().unwrap();
    let repo_root = td.path().join("repo");
    let srcroot = repo_root.join("App");
    fs::create_dir_all(&srcroot).unwrap();
    let xcfilelist = srcroot.join("Inputs.xcfilelist");
    fs::write(
        &xcfilelist,
        "# Leading comment\n\n${SRCROOT}/../.secrets/Secrets.age\n$(SRCROOT)/./Local.txt\n",
    )
    .unwrap();

    let mut vars = BTreeMap::new();
    vars.insert("SRCROOT".into(), srcroot.display().to_string());
    let entries = read_xcfilelist_paths(&xcfilelist, &srcroot, &vars).unwrap();
    assert_eq!(
        entries,
        vec![
            repo_root.join(".secrets/Secrets.age"),
            srcroot.join("Local.txt"),
        ],
        "xcfilelist entries must expand variables and lexically collapse .. and ."
    );

    let out_dir = td.path().join("tmp/xcfilelists");
    let resolved_path =
        write_resolved_xcfilelist(&out_dir, "InputFileList-000-0.xcfilelistResolved", &entries)
            .unwrap();
    let contents = fs::read_to_string(&resolved_path).unwrap();
    assert_eq!(
        contents,
        format!(
            "{}\n{}\n",
            repo_root.join(".secrets/Secrets.age").display(),
            srcroot.join("Local.txt").display()
        ),
        "resolved xcfilelist must contain expanded, normalized lines with trailing newline"
    );

    // End-to-end check: a bash `while read` loop reading `$SCRIPT_INPUT_FILE_LIST_0` sees
    // the exact collapsed path matching `${SRCROOT%/*}/.secrets/Secrets.age`.
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let work_dir = td.path().join("work");
    let products_dir = td.path().join("Products/Debug-iphonesimulator");
    let bundle_dir = products_dir.join("App.app");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&bundle_dir).unwrap();
    let out_file = td.path().join("out/generated.txt");

    let target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "APP".into(),
        name: "App".into(),
        product_name: "App".into(),
        module_name: "App".into(),
        bundle_id: "io.xcloom.app".into(),
        product_type: "com.apple.product-type.application".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: Default::default(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        header_search_dirs: Vec::new(),
        sources: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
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
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::from([("SRCROOT".into(), srcroot.display().to_string())]),
        settings_diagnostics: Vec::new(),
    };
    let phase = crate::pbxproj_build::PbxShellScriptPhase {
        name: "Verify Resolved Filelist".into(),
        shell_path: "/bin/bash".into(),
        shell_script: r#"set -euo pipefail
expected="${SRCROOT%/*}/.secrets/Secrets.age"
found=false
while read -r line; do
  if [ "$line" = "$expected" ]; then
    found=true
  fi
done < "$SCRIPT_INPUT_FILE_LIST_0"
if [ "$found" != "true" ]; then
  echo "missing $expected in $SCRIPT_INPUT_FILE_LIST_0" >&2
  exit 1
fi
echo "$FRAMEWORKS_FOLDER_PATH|$PLUGINS_FOLDER_PATH|$FULL_PRODUCT_NAME" > "$SCRIPT_OUTPUT_FILE_0"
"#
        .into(),
        input_paths: Vec::new(),
        output_paths: vec![out_file.display().to_string()],
        input_file_list_paths: vec!["$(SRCROOT)/Inputs.xcfilelist".into()],
        output_file_list_paths: Vec::new(),
        based_on_dependency_analysis: false,
        run_only_for_deployment_postprocessing: false,
        stage: crate::pbxproj_build::PbxScriptStage::PreCompile,
    };
    let cache_dir = td.path().join("cas");
    let mod_cache = td.path().join("modcache");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let script_env = BTreeMap::new();
    let env = ScriptPhaseEnv {
        target: &target,
        project_path: None,
        source_root: &srcroot,
        target_work_dir: &work_dir,
        products_dir: &products_dir,
        bundle_dir: &bundle_dir,
        bundle_rel_name: "App.app",
        bundle_id: "io.xcloom.app",
        configuration: "Debug",
        is_archive: false,
        tc: &tc,
        script_env: &script_env,
    };
    run_trusted_shell_script_phases(
        std::slice::from_ref(&phase),
        crate::pbxproj_build::PbxScriptStage::PreCompile,
        &env,
        &ctx,
    )
    .expect("script reading resolved SCRIPT_INPUT_FILE_LIST_0 must succeed");
    assert_eq!(
        fs::read_to_string(&out_file).unwrap().trim(),
        "App.app/Frameworks|App.app/PlugIns|App.app"
    );
}

#[cfg(unix)]
#[test]
fn derived_build_dir_supports_build_prefix_strip_to_source_packages() {
    let td = tempfile::tempdir().unwrap();
    let work_root = td.path().join("Build/work/dd/direct-build");
    let products_dir = work_root.join("Products/Debug-iphonesimulator");
    fs::create_dir_all(&products_dir).unwrap();
    let sp_dir = td.path().join("cache/source-packages/abc");
    let crashlytics_run = sp_dir.join("checkouts/firebase-ios-sdk/Crashlytics/run");
    fs::create_dir_all(crashlytics_run.parent().unwrap()).unwrap();
    fs::write(&crashlytics_run, "#!/bin/sh\n").unwrap();

    let build_dir =
        script_phases::ensure_xcode_derived_build_dir(&products_dir, std::slice::from_ref(&sp_dir));
    assert_eq!(build_dir, work_root.join("Build/Products"));
    // Even though an ancestor directory is named `Build`, stripping the shortest `/Build/*`
    // suffix yields `work_root` whose `SourcePackages` symlink points to `sp_dir`.
    let build_dir_str = build_dir.display().to_string();
    let stripped = build_dir_str
        .rsplit_once("/Build/")
        .map(|(prefix, _)| prefix)
        .unwrap();
    assert_eq!(Path::new(stripped), work_root);
    assert!(Path::new(stripped)
        .join("SourcePackages/checkouts/firebase-ios-sdk/Crashlytics/run")
        .is_file());
}

#[cfg(unix)]
#[test]
fn copied_png_resource_strips_execute_bits_matching_copy_png_file() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("src");
    let dst_dir = td.path().join("App.app");
    fs::create_dir_all(&src_root).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();

    let png = src_root.join("NotificationError.png");
    fs::write(&png, b"\x89PNG\r\n\x1a\n").unwrap();
    fs::set_permissions(&png, fs::Permissions::from_mode(0o755)).unwrap();

    let script = src_root.join("helper.sh");
    fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let mut target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "APP".into(),
        name: "App".into(),
        product_name: "App".into(),
        module_name: "App".into(),
        bundle_id: "io.xcloom.app".into(),
        product_type: "com.apple.product-type.application".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: Default::default(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        header_search_dirs: Vec::new(),
        sources: Vec::new(),
        resources: vec![
            crate::pbxproj_build::PbxResourceItem::BundleFile(png),
            crate::pbxproj_build::PbxResourceItem::BundleFile(script),
        ],
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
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
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    // Provide a hermetic `copypng` stub under the synthetic `DEVELOPER_DIR/usr/bin` that preserves
    // the input's `0o755` mode so `populate_direct_bundle_resources` exercises both CopyPNGFile
    // tool dispatch and `normalize_copied_resource_mode`'s execute-bit stripping.
    let fake_copypng = tc.developer_dir.join("usr/bin/copypng");
    fs::create_dir_all(fake_copypng.parent().unwrap()).unwrap();
    fs::write(
        &fake_copypng,
        "#!/bin/sh\nset -eu\nwhile [ $# -gt 2 ]; do shift; done\ncp -p \"$1\" \"$2\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_copypng, fs::Permissions::from_mode(0o755)).unwrap();
    let cache_dir = td.path().join("cas");
    let mod_cache = td.path().join("modcache");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let fams = vec!["iphone".to_string()];
    let _ =
        populate_direct_bundle_resources(&target, &src_root, &dst_dir, "17.0", &fams, "en", &ctx)
            .unwrap();
    let png_mode = fs::metadata(dst_dir.join("NotificationError.png"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(png_mode, 0o644, "copied PNG must have execute bits cleared");
    let script_mode = fs::metadata(dst_dir.join("helper.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        script_mode & 0o111,
        0o111,
        "non-PNG resource must preserve its execute bits"
    );
    target.resources.clear();
}

#[cfg(unix)]
#[test]
fn embed_swift_stdlib_dylibs_copies_dereferenced_dylib_and_fails_closed_when_tool_missing() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Demo.app");
    let fw_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&app_dir).unwrap();

    // Create a dummy executable that has no `@rpath/libswift` loads -> must skip tool cleanly.
    let exec_path = app_dir.join("Demo");
    fs::write(&exec_path, b"not-a-macho").unwrap();

    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let cache_dir = td.path().join("cas");
    let mod_cache = td.path().join("modcache");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let mut digests = BTreeMap::new();
    let mut unsigned = Vec::new();
    let skipped = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: &[],
            frameworks_dir: &fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "16.0",
            always_embed: false,
            code_sign: false,
            prev_signed: false,
            prev_digests: &BTreeMap::new(),
        },
        &ctx,
        &mut digests,
        &mut unsigned,
    )
    .unwrap();
    assert!(!skipped && digests.is_empty());

    // Negative fixture: always_embed=true without swift-stdlib-tool must fail closed.
    let err = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: &[],
            frameworks_dir: &fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "16.0",
            always_embed: true,
            code_sign: false,
            prev_signed: false,
            prev_digests: &BTreeMap::new(),
        },
        &ctx,
        &mut digests,
        &mut unsigned,
    )
    .expect_err("missing swift-stdlib-tool must fail closed when scan is required");
    assert!(
        format!("{err:#}").contains("swift-stdlib-tool"),
        "expected swift-stdlib-tool error, got {err:#}"
    );

    // Positive + OS-filter fixture: mock swift-stdlib-tool returning:
    // - a symlinked swift-6.2/libswiftCompatibilitySpan.dylib (kept for iOS 16.0, filtered for 26.0)
    // - swift-5.0/libswiftCore.dylib (filtered for iOS 16.0 >= 12.2)
    // - swift-5.5/libswift_Concurrency.dylib (filtered for iOS 16.0 >= 15.0)
    let swift50_dir = td.path().join("usr/lib/swift-5.0/iphonesimulator");
    let swift55_dir = td.path().join("usr/lib/swift-5.5/iphonesimulator");
    let swift62_dir = td.path().join("usr/lib/swift-6.2/iphonesimulator");
    fs::create_dir_all(&swift50_dir).unwrap();
    fs::create_dir_all(&swift55_dir).unwrap();
    fs::create_dir_all(&swift62_dir).unwrap();
    let core_dylib = swift50_dir.join("libswiftCore.dylib");
    let conc_dylib = swift55_dir.join("libswift_Concurrency.dylib");
    fs::write(&core_dylib, b"swift-core").unwrap();
    fs::write(&conc_dylib, b"swift-concurrency").unwrap();

    let real_dylib = td.path().join("libswiftCompatibilitySpan.real.dylib");
    fs::write(&real_dylib, b"compat-span-dylib").unwrap();
    fs::set_permissions(&real_dylib, fs::Permissions::from_mode(0o755)).unwrap();
    let sym_dylib = swift62_dir.join("libswiftCompatibilitySpan.dylib");
    std::os::unix::fs::symlink(&real_dylib, &sym_dylib).unwrap();

    let dev_dir = td.path().join("Dev");
    let tool_dir = dev_dir.join("usr/bin");
    fs::create_dir_all(&tool_dir).unwrap();
    let mock_tool = tool_dir.join("swift-stdlib-tool");
    xcloom_test_support::write_cached_stub_script(
        &mock_tool,
        &format!(
            "#!/bin/sh\necho \"{}\"\necho \"{}\"\necho \"{}\"\n",
            core_dylib.display(),
            conc_dylib.display(),
            sym_dylib.display()
        ),
    );
    let mut tc_with_tool = tc.clone();
    tc_with_tool.developer_dir = dev_dir;

    let ctx_with_tool = DirectBuildCtx {
        tc: &tc_with_tool,
        ..ctx
    };
    let staged = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: &[],
            frameworks_dir: &fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "16.0",
            always_embed: true,
            code_sign: false,
            prev_signed: false,
            prev_digests: &BTreeMap::new(),
        },
        &ctx_with_tool,
        &mut digests,
        &mut unsigned,
    )
    .unwrap();
    assert!(staged);
    let dst = fw_dir.join("libswiftCompatibilitySpan.dylib");
    let dst_meta = fs::symlink_metadata(&dst).unwrap();
    assert!(
        !dst_meta.file_type().is_symlink() && dst_meta.is_file(),
        "embedded stdlib dylib must be a dereferenced regular file"
    );
    assert_eq!(fs::read(&dst).unwrap(), b"compat-span-dylib");
    assert!(digests.contains_key("Frameworks/libswiftCompatibilitySpan.dylib"));
    assert!(
        !fw_dir.join("libswiftCore.dylib").exists(),
        "iOS 16.0 must filter out swift-5.0/libswiftCore.dylib"
    );
    assert!(
        !fw_dir.join("libswift_Concurrency.dylib").exists(),
        "iOS 16.0 must filter out swift-5.5/libswift_Concurrency.dylib"
    );
    assert_eq!(unsigned, vec![dst]);

    // On iOS 26.0, libswiftCompatibilitySpan.dylib is also in the OS and must be filtered out.
    let fw_dir_26 = td.path().join("Demo26.app/Frameworks");
    let mut digests_26 = BTreeMap::new();
    let mut unsigned_26 = Vec::new();
    let staged_26 = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: &[],
            frameworks_dir: &fw_dir_26,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "26.0",
            always_embed: true,
            code_sign: false,
            prev_signed: false,
            prev_digests: &BTreeMap::new(),
        },
        &ctx_with_tool,
        &mut digests_26,
        &mut unsigned_26,
    )
    .unwrap();
    assert!(!staged_26);
    assert!(digests_26.is_empty());
    assert!(unsigned_26.is_empty());
}

#[test]
fn should_embed_static_xcf_stub_blocks_do_not_embed_and_missing_plist_and_rejects_traversal() {
    use crate::xcframework::{ResolvedXcFrameworkSlice, XcFrameworkLinkage, XcFrameworkSliceInfo};
    use std::collections::BTreeSet;

    let td = tempfile::tempdir().unwrap();
    let mk_slice = |name: &str, linkage: XcFrameworkLinkage, write_plist: bool| {
        let xcf_dir = td.path().join(format!("{name}.xcframework"));
        let slice_dir = xcf_dir.join("ios-arm64-simulator");
        let lib_dir = slice_dir.join(format!("{name}.framework"));
        fs::create_dir_all(&lib_dir).unwrap();
        if write_plist {
            fs::write(lib_dir.join("Info.plist"), b"<plist/>").unwrap();
        }
        ResolvedXcFrameworkSlice {
            xcframework_name: name.into(),
            xcframework_dir: xcf_dir,
            info: XcFrameworkSliceInfo {
                library_identifier: "ios-arm64-simulator".into(),
                library_path: format!("{name}.framework"),
                binary_path: Some(format!("{name}.framework/{name}")),
                headers_path: None,
                bitcode_symbol_maps_path: None,
                debug_symbols_path: None,
                supported_platform: "ios".into(),
                supported_platform_variant: Some("simulator".into()),
                supported_architectures: vec!["arm64".into()],
            },
            slice_dir,
            binary_path: lib_dir.join(name),
            binary_rel_in_framework: Some(PathBuf::from(name)),
            library_path: lib_dir,
            headers_dir: None,
            modulemap_path: None,
            swiftmodule_search_dir: None,
            linkage,
            framework_name: Some(name.into()),
            companion_bundles: Vec::new(),
        }
    };

    let link_only = mk_slice("LinkOnlyStatic", XcFrameworkLinkage::StaticFramework, true);
    let embedded = mk_slice("EmbeddedStatic", XcFrameworkLinkage::StaticFramework, true);
    let no_plist = mk_slice("NoPlistStatic", XcFrameworkLinkage::StaticFramework, false);
    let dyn_fw = mk_slice("DynamicKit", XcFrameworkLinkage::DynamicFramework, true);

    let allow_dirs: BTreeSet<PathBuf> = [
        embedded.xcframework_dir.clone(),
        no_plist.xcframework_dir.clone(),
        dyn_fw.xcframework_dir.clone(),
    ]
    .into_iter()
    .collect();

    assert!(
        !crate::direct_macos::app_bundle::should_embed_static_xcf_stub(&link_only, &allow_dirs),
        "link-only (Do Not Embed) static xcframework must never be embedded as a codeless stub"
    );
    assert!(
        crate::direct_macos::app_bundle::should_embed_static_xcf_stub(&embedded, &allow_dirs),
        "allowed static xcframework carrying Info.plist must embed as codeless stub"
    );
    assert!(
        !crate::direct_macos::app_bundle::should_embed_static_xcf_stub(&no_plist, &allow_dirs),
        "static xcframework missing Info.plist must not embed as codeless stub"
    );
    assert!(
        !crate::direct_macos::app_bundle::should_embed_static_xcf_stub(&dyn_fw, &allow_dirs),
        "dynamic xcframework takes DynXcf path, not StaticXcfStub"
    );

    // Path-traversal framework name fails closed before invoking clang.
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mod-cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let err = crate::direct_macos::app_bundle::compile_codeless_framework_stub_cached(
        "../evil",
        "arm64-apple-ios17.0-simulator",
        &ctx,
    )
    .expect_err("path-traversal codeless stub name must fail closed");
    assert!(
        err.to_string().contains("single normal path component"),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[test]
fn embed_swift_stdlib_dylibs_prunes_stale_without_self_trigger_resigns_and_rejects_malformed_os() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Strict OS version parser rejects malformed strings.
    assert_eq!(parse_os_version_strict("15"), Some((15, 0, 0)));
    assert_eq!(parse_os_version_strict("15.2.3"), Some((15, 2, 3)));
    assert_eq!(parse_os_version_strict("15.beta"), None);
    assert_eq!(parse_os_version_strict("15..0"), None);
    assert_eq!(parse_os_version_strict("15.0.0.1"), None);
    assert_eq!(parse_os_version_strict(""), None);

    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("mod-cache");
    let app_dir = td.path().join("Demo.app");
    let fw_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    fs::create_dir_all(&fw_dir).unwrap();
    let exec_path = app_dir.join("Demo");
    fs::write(&exec_path, b"not-a-macho").unwrap();

    let swift62_dir = td.path().join("usr/lib/swift-6.2/iphonesimulator");
    fs::create_dir_all(&swift62_dir).unwrap();
    let src_dylib = swift62_dir.join("libswiftCompatibilitySpan.dylib");
    fs::write(&src_dylib, b"compat-span-bytes").unwrap();
    fs::set_permissions(&src_dylib, fs::Permissions::from_mode(0o755)).unwrap();

    // Mock swift-stdlib-tool prints libswiftCompatibilitySpan.dylib ONLY when either
    // `$marker` exists OR `libswiftCompatibilitySpan.dylib` was passed in argv (`--scan-executable`),
    // proving that previously-staged stdlib dylibs are never scanned and no temp stash dir is
    // created inside `Demo.app`.
    let dev_dir = td.path().join("Dev");
    let tool_dir = dev_dir.join("usr/bin");
    fs::create_dir_all(&tool_dir).unwrap();
    let marker = td.path().join("need-span");
    fs::write(&marker, b"1").unwrap();
    let mock_tool = tool_dir.join("swift-stdlib-tool");
    xcloom_test_support::write_cached_stub_script(
        &mock_tool,
        &format!(
            "#!/bin/sh\nif [ -f \"{}\" ]; then echo \"{}\"; fi\ncase \"$*\" in *libswiftCompatibilitySpan.dylib*) echo \"{}\" ;; esac\n",
            marker.display(),
            src_dylib.display(),
            src_dylib.display()
        ),
    );

    let mut tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    tc.developer_dir = dev_dir;
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    // Build 1 (unsigned): embeds libswiftCompatibilitySpan.dylib.
    let mut digests1 = BTreeMap::new();
    let mut unsigned1 = Vec::new();
    let changed1 = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: std::slice::from_ref(&fw_dir),
            frameworks_dir: &fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "16.0",
            always_embed: true,
            code_sign: false,
            prev_signed: false,
            prev_digests: &BTreeMap::new(),
        },
        &ctx,
        &mut digests1,
        &mut unsigned1,
    )
    .unwrap();
    assert!(changed1);
    let dst = fw_dir.join("libswiftCompatibilitySpan.dylib");
    assert!(dst.is_file());
    assert_eq!(unsigned1, vec![dst.clone()]);

    // Build 2 (`code_sign: false -> true`, digest matches, prev_signed == false): must re-stage &
    // queue dst in unsigned_nested_items so incremental rebuild signs the previously unsigned dylib!
    let mut digests2 = BTreeMap::new();
    let mut unsigned2 = Vec::new();
    let changed2 = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: std::slice::from_ref(&fw_dir),
            frameworks_dir: &fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "16.0",
            always_embed: true,
            code_sign: true,
            prev_signed: false,
            prev_digests: &digests1,
        },
        &ctx,
        &mut digests2,
        &mut unsigned2,
    )
    .unwrap();
    assert!(
        changed2,
        "code_sign false -> true must mark changed and re-queue unsigned stdlib dylib"
    );
    assert_eq!(unsigned2, vec![dst.clone()]);

    // Build 3: consumer no longer needs Span (`marker` removed). Stash-before-scan must prevent
    // the previously-staged dylib from self-triggering, removing it from Frameworks/ and digests!
    fs::remove_file(&marker).unwrap();
    let mut digests3 = BTreeMap::new();
    let mut unsigned3 = Vec::new();
    let changed3 = crate::direct_macos::app_bundle::embed_swift_stdlib_dylibs(
        &crate::direct_macos::app_bundle::SwiftStdlibEmbedSpec {
            exec_path: &exec_path,
            scan_folders: std::slice::from_ref(&fw_dir),
            frameworks_dir: &fw_dir,
            frameworks_key_prefix: "Frameworks",
            deployment_target: "16.0",
            always_embed: true,
            code_sign: false,
            prev_signed: false,
            prev_digests: &digests2,
        },
        &ctx,
        &mut digests3,
        &mut unsigned3,
    )
    .unwrap();
    assert!(
        changed3,
        "dropping obsolete stdlib dylib must report changed=true"
    );
    assert!(
        !dst.exists(),
        "obsolete libswiftCompatibilitySpan.dylib must be removed and not self-triggered"
    );
    assert!(digests3.is_empty());
    assert!(unsigned3.is_empty());
}

/// Real host `clang` oracle verifying `compile_codeless_framework_stub_cached` emits a valid
/// thin `MH_DYLIB` with exact `@rpath/<Name>.framework/<Name>` install name and reproducible bytes.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn codeless_framework_stub_real_clang_oracle_emits_deterministic_mh_dylib() {
    let tc = probe_macos_direct_toolchain(xcloom_core::config::ApplePlatform::IosSimulator, None)
        .expect("oracle run needs a real Xcode iOS Simulator toolchain");
    let td = tempfile::tempdir().unwrap();
    let run_once = |label: &str| {
        let cache_dir = td.path().join(format!("cache-{label}"));
        let mod_cache = td.path().join(format!("mod-{label}"));
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&mod_cache).unwrap();
        let stat_cache = StatHashCache::load(&cache_dir);
        let hdr_cache = Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cache_dir,
            global_cache_dir: None,
            shared_module_cache: &mod_cache,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        crate::direct_macos::app_bundle::compile_codeless_framework_stub_cached(
            "CodelessDemo",
            "arm64-apple-ios17.0-simulator",
            &ctx,
        )
        .expect("real clang codeless stub compilation must succeed")
    };

    let (k1, bin1) = run_once("a");
    let (k2, bin2) = run_once("b");
    assert_eq!(k1, k2);
    let bytes1 = fs::read(&bin1).unwrap();
    let bytes2 = fs::read(&bin2).unwrap();
    assert_eq!(
        bytes1, bytes2,
        "-Xlinker -reproducible must produce identical stub dylib bytes across clean caches"
    );
    assert!(bytes1.len() >= 32);
    // 64-bit little-endian Mach-O magic (`MH_MAGIC_64 = 0xfeedfacf`) and `MH_DYLIB` (`filetype = 6`).
    let magic = u32::from_le_bytes(bytes1[0..4].try_into().unwrap());
    let filetype = u32::from_le_bytes(bytes1[12..16].try_into().unwrap());
    assert_eq!(magic, 0xfeed_facf, "expected 64-bit Mach-O stub binary");
    assert_eq!(filetype, 6, "expected MH_DYLIB (6) stub binary");
    assert_eq!(
        xcloom_core::macho::macho_file_archs(&bin1).unwrap(),
        vec!["arm64".to_string()]
    );
    assert!(
        xcloom_core::macho::extract_macho_superblob_metadata(&bin1)
            .unwrap()
            .is_some(),
        "-adhoc_codesign must embed a valid Mach-O code signature"
    );
    let mut otool = std::process::Command::new("/usr/bin/otool");
    otool.args(["-D", &bin1.display().to_string()]);
    let out = xcloom_core::process_guard::output_within(
        otool,
        std::time::Duration::from_secs(15),
        true,
        "otool -D",
    )
    .unwrap();
    assert!(out.status.success());
    let otool_txt = String::from_utf8_lossy(&out.stdout);
    assert!(
        otool_txt
            .lines()
            .any(|l| l.trim() == "@rpath/CodelessDemo.framework/CodelessDemo"),
        "expected @rpath/CodelessDemo.framework/CodelessDemo install name, got:\n{otool_txt}"
    );
}

#[test]
fn app_resource_membership_only_retires_previously_copied_files() {
    use crate::pbxproj_build::{PbxResourceItem, ResolvedPbxTarget};
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Demo.app");
    let root = app.join("Contents/Resources");
    let localized = root.join("fr.lproj/Banner.txt");
    fs::create_dir_all(localized.parent().unwrap()).unwrap();
    fs::write(&localized, "old").unwrap();
    fs::write(root.join("Required.plist"), "same output").unwrap();
    fs::write(root.join("Script.txt"), "unrelated").unwrap();
    let mut target = ResolvedPbxTarget {
        resources: vec![
            PbxResourceItem::BundleFile("A/Required.plist".into()),
            PbxResourceItem::LocalizedFile {
                lang: "fr".into(),
                path: "Source/Banner.txt".into(),
            },
        ],
        ..Default::default()
    };
    let mut state = BundleIncrementalState::default();
    state.copied_app_resources = state.reconcile_app_resources(&app, &root, &target).unwrap();
    let record = td.path().join("state.json");
    save_bundle_state(&record, &state).unwrap();
    let mut prev = load_bundle_state(&record);
    target.resources = vec![PbxResourceItem::BundleFile("B/Required.plist".into())];
    prev.reconcile_app_resources(&app, &root, &target).unwrap();
    assert!(!localized.exists());
    assert_eq!(
        fs::read(root.join("Required.plist")).unwrap(),
        b"same output"
    );
    assert_eq!(fs::read(root.join("Script.txt")).unwrap(), b"unrelated");
    prev.copied_app_resources.insert("../state.json".into());
    assert!(prev.reconcile_app_resources(&app, &root, &target).is_err());
    assert!(record.is_file());
}

#[test]
fn missing_bundle_inputs_cannot_reuse_staged_resources() {
    use crate::pbxproj_build::PbxResourceItem;
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(root, None);
    let output = root.join("App.app");
    let fams = vec!["iphone".to_string()];
    for (name, resource) in [
        (
            "Required.plist",
            PbxResourceItem::BundleFile(root.join("Required.plist")),
        ),
        (
            "fr.lproj/Banner.txt",
            PbxResourceItem::LocalizedFile {
                lang: "fr".into(),
                path: root.join("fr.lproj/Banner.txt"),
            },
        ),
    ] {
        let mut target = crate::pbxproj_build::ResolvedPbxTarget {
            name: "App".into(),
            resources: vec![resource],
            ..Default::default()
        };
        let src = root.join(name);
        let dst = output.join(name);
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(&src, "original").unwrap();
        fs::copy(&src, &dst).unwrap();
        let digest = |t: &crate::pbxproj_build::ResolvedPbxTarget,
                      cache: Option<&StatHashCache>| {
            compute_bundle_resources_digest_with_stat_cache(
                t, root, "17.0", &tc, &fams, "en", cache,
            )
        };
        let cache = StatHashCache::in_memory();
        let original = digest(&target, Some(&cache)).unwrap();
        assert!(bundle_resource_outputs_present(&target, &output, false));
        fs::remove_file(&src).unwrap();
        for cached in [None, Some(&cache)] {
            let err = digest(&target, cached).unwrap_err();
            assert!(format!("{err:#}").contains(name), "{err:#}");
        }
        assert!(!bundle_resource_outputs_present(&target, &output, false));
        fs::write(&src, "replacement").unwrap();
        assert_ne!(original, digest(&target, Some(&cache)).unwrap());
        fs::remove_file(src).unwrap();
        target.resources.clear();
        assert!(digest(&target, None).is_ok());
    }
}

#[test]
fn bundle_resources_digest_aligns_with_xcode_vcs_excludes_and_uses_effective_target_platform() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let pkg_dir = src_root.join("App/Packages/MiniKit");
    fs::create_dir_all(pkg_dir.join("Sources/MiniKit")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/MiniKit/Lib.swift"),
        "public let v = 1\n",
    )
    .unwrap();

    let mut target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "APP".into(),
        name: "App".into(),
        product_name: "App".into(),
        module_name: "App".into(),
        product_type: "com.apple.product-type.application".into(),
        resources: vec![crate::pbxproj_build::PbxResourceItem::BundleFile(
            pkg_dir.clone(),
        )],
        ..Default::default()
    };

    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let fams = vec!["iphone".to_string()];

    let dig_clean_nocache =
        compute_bundle_resources_digest(&target, &src_root, "17.0", &tc, &fams, "en").unwrap();
    let sc1 = StatHashCache::in_memory();
    let dig_clean_cache = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &src_root,
        "17.0",
        &tc,
        &fams,
        "en",
        Some(&sc1),
    )
    .unwrap();
    assert_eq!(
        dig_clean_nocache, dig_clean_cache,
        "stat_cache and non-stat_cache bundle resource digests must match"
    );

    // Add Xcode's 5 `builtin-copy` VCS/Finder exclusions inside the nested package folder: BOTH
    // digest modes must ignore them identically to `copy_dir_excluding_xcode_vcs`.
    fs::write(pkg_dir.join(".DS_Store"), b"finder").unwrap();
    for excluded in [".git", ".svn", "CVS", ".hg"] {
        let d = pkg_dir.join(excluded);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("artifact.bin"), b"ignored").unwrap();
    }
    let dig_vcs_nocache =
        compute_bundle_resources_digest(&target, &src_root, "17.0", &tc, &fams, "en").unwrap();
    let sc2 = StatHashCache::in_memory();
    let dig_vcs_cache = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &src_root,
        "17.0",
        &tc,
        &fams,
        "en",
        Some(&sc2),
    )
    .unwrap();
    assert_eq!(
        dig_vcs_nocache, dig_clean_nocache,
        "Xcode VCS/Finder excludes must not perturb non-stat_cache resource digest"
    );
    assert_eq!(
        dig_vcs_cache, dig_clean_cache,
        "Xcode VCS/Finder excludes must not perturb stat_cache resource digest"
    );

    // Non-VCS subdirectories (`node_modules`, `.swiftpm`) ARE copied by Xcode `builtin-copy`, so
    // BOTH digest modes MUST include them identically.
    for included in ["node_modules", ".swiftpm"] {
        let d = pkg_dir.join(included);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("payload.bin"), b"copied-into-app").unwrap();
    }
    let dig_copied_nocache =
        compute_bundle_resources_digest(&target, &src_root, "17.0", &tc, &fams, "en").unwrap();
    let sc3 = StatHashCache::in_memory();
    let dig_copied_cache = compute_bundle_resources_digest_with_stat_cache(
        &target,
        &src_root,
        "17.0",
        &tc,
        &fams,
        "en",
        Some(&sc3),
    )
    .unwrap();
    assert_eq!(
        dig_copied_nocache, dig_copied_cache,
        "stat_cache and non-stat_cache digests must match with node_modules/.swiftpm"
    );
    assert_ne!(
        dig_copied_nocache, dig_clean_nocache,
        "copied node_modules/.swiftpm entries must be hashed into the bundle resource digest"
    );

    // Mutating a real file inside the package MUST change both digests.
    fs::write(
        pkg_dir.join("Sources/MiniKit/Lib.swift"),
        "public let v = 2\n",
    )
    .unwrap();
    let dig_mutated =
        compute_bundle_resources_digest(&target, &src_root, "17.0", &tc, &fams, "en").unwrap();
    assert_ne!(dig_mutated, dig_clean_nocache);

    // `SDKROOT = macosx` on a target flips `effective_target_platform` to macOS, which changes
    // `CopyPngPolicy` defaults (`COMPRESS_PNG_FILES`/`STRIP_PNG_TEXT` default NO on macOS).
    target
        .build_settings
        .insert("SDKROOT".into(), "macosx".into());
    let dig_mac_eff =
        compute_bundle_resources_digest(&target, &src_root, "17.0", &tc, &fams, "en").unwrap();
    assert_ne!(
        dig_mac_eff, dig_mutated,
        "CopyPngPolicy must resolve via effective_target_platform"
    );
}

#[cfg(unix)]
#[test]
fn reconcile_app_resources_unlinks_stale_symlink_leaves_without_touching_external_targets() {
    use crate::pbxproj_build::{PbxResourceItem, ResolvedPbxTarget};
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("secret.txt");
    fs::write(&secret, b"do-not-delete").unwrap();

    // 1. Nested macOS-style resources (`Contents/Resources/`) + flat iOS-style root (`app == res`).
    for (bundle_name, res_rel) in [("MacDemo.app", "Contents/Resources"), ("IosDemo.app", "")] {
        let app = td.path().join(bundle_name);
        let root = if res_rel.is_empty() {
            app.clone()
        } else {
            app.join(res_rel)
        };
        fs::create_dir_all(&root).unwrap();

        let live_link = root.join("StaleLink.txt");
        let dangling_link = root.join("DanglingLink.txt");
        let kept_file = root.join("Keep.txt");
        symlink(&secret, &live_link).unwrap();
        symlink(outside.join("nonexistent.txt"), &dangling_link).unwrap();
        fs::write(&kept_file, b"keep").unwrap();

        let mut prev = BundleIncrementalState::default();
        let prefix = Path::new(res_rel);
        prev.copied_app_resources
            .insert(prefix.join("StaleLink.txt"));
        prev.copied_app_resources
            .insert(prefix.join("DanglingLink.txt"));
        prev.copied_app_resources
            .insert(prefix.join("AlreadyGone.txt"));
        prev.copied_app_resources.insert(prefix.join("Keep.txt"));

        let target = ResolvedPbxTarget {
            resources: vec![PbxResourceItem::BundleFile("Src/Keep.txt".into())],
            ..Default::default()
        };
        let next = prev.reconcile_app_resources(&app, &root, &target).unwrap();
        assert_eq!(next.len(), 1);
        assert!(
            fs::symlink_metadata(&live_link).is_err(),
            "{bundle_name}: stale symlink leaf must be removed"
        );
        assert!(
            fs::symlink_metadata(&dangling_link).is_err(),
            "{bundle_name}: dangling stale symlink leaf must be removed"
        );
        assert_eq!(
            fs::read(&secret).unwrap(),
            b"do-not-delete",
            "{bundle_name}: symlink target outside bundle must remain untouched"
        );
        assert_eq!(fs::read(&kept_file).unwrap(), b"keep");

        // 2. A symlinked parent directory inside the bundle MUST still fail closed without
        //    deleting files in the outside target directory.
        let escaped_dir = root.join("EscapedSub");
        symlink(&outside, &escaped_dir).unwrap();
        let mut hostile = BundleIncrementalState::default();
        hostile
            .copied_app_resources
            .insert(prefix.join("EscapedSub/secret.txt"));
        assert!(
            hostile
                .reconcile_app_resources(&app, &root, &target)
                .is_err(),
            "{bundle_name}: symlinked parent directory must fail closed"
        );
        assert_eq!(fs::read(&secret).unwrap(), b"do-not-delete");
    }
}

#[test]
fn sibling_resource_bundle_in_app_resources_phase_passes_resource_digest() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let xp = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::write(repo.join("App.swift"), "struct App {}\n").unwrap();
    fs::write(repo.join("Local.txt"), "local-res\n").unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP, T_BUNDLE ); };
		GRP = { isa = PBXGroup; children = ( F_APP, F_LOCAL, F_BUNDLE_PROD ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		F_LOCAL = { isa = PBXFileReference; lastKnownFileType = text; path = Local.txt; sourceTree = "<group>"; };
		F_BUNDLE_PROD = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; path = Sibling.bundle; sourceTree = BUILT_PRODUCTS_DIR; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_LOCAL = { isa = PBXBuildFile; fileRef = F_LOCAL; };
		BF_BUNDLE_PROD = { isa = PBXBuildFile; fileRef = F_BUNDLE_PROD; };
		PH_APP_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		PH_APP_RES = { isa = PBXResourcesBuildPhase; files = ( BF_LOCAL, BF_BUNDLE_PROD ); };
		PH_BUNDLE_RES = { isa = PBXResourcesBuildPhase; files = ( BF_LOCAL ); };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_APP_SRC, PH_APP_RES );
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		T_BUNDLE = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_BUNDLE;
			buildPhases = ( PH_BUNDLE_RES );
			dependencies = ();
			name = SiblingResources;
			productName = Sibling;
			productReference = F_BUNDLE_PROD;
			productType = "com.apple.product-type.bundle";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = "com.example.demo"; }; name = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_BUNDLE = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Sibling; PRODUCT_BUNDLE_IDENTIFIER = "com.example.sibling"; }; name = Debug; };
		CL_BUNDLE = { isa = XCConfigurationList; buildConfigurations = ( CFG_BUNDLE ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
        &xp,
        "Debug",
        xcloom_core::config::ApplePlatform::IosSimulator,
        Some("27.0"),
    )
    .unwrap();
    let app = proj.targets.iter().find(|t| t.name == "Demo").unwrap();
    assert!(app.dependency_target_ids.contains(&"T_BUNDLE".to_string()));

    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let fams = vec!["iphone".to_string()];
    let sc = StatHashCache::in_memory();
    let digest = compute_bundle_resources_digest_with_stat_cache(
        app,
        &proj.source_root,
        "17.0",
        &tc,
        &fams,
        "en",
        Some(&sc),
    )
    .expect(
        "app referencing sibling BUILT_PRODUCTS_DIR resource bundle must not fail fingerprinting",
    );
    assert!(!digest.is_empty());
}
