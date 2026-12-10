use super::MacosDirectToolchain;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;

/// Exit code returned by Swift Testing's `__swiftPMEntryPoint` (`EX_UNAVAILABLE`) when `--filter`
/// matched zero Swift Testing `@Test` cases in the loaded bundle.
pub const SWIFT_TESTING_NO_MATCH_EXIT_CODE: i32 = 69;

/// Environment variable consumed by the cached `XCLoomSwiftTestingRunner` binary and
/// `libXCLoomSwiftTestingInject.dylib` to `dlopen` a compiled `.xctest` Mach-O executable before
/// entering `Testing.__swiftPMEntryPoint`.
pub const XCLOOM_TEST_BUNDLE_PATH_ENV: &str = "XCLOOM_TEST_BUNDLE_PATH";

/// Environment variable containing a JSON array of Swift Testing filter regexes consumed by
/// `libXCLoomSwiftTestingInject.dylib` inside a `TEST_HOST` app process without altering the host
/// app's `CommandLine.arguments`.
pub const XCLOOM_ST_FILTERS_ENV: &str = "XCLOOM_ST_FILTERS";

/// Environment variable naming the file `libXCLoomSwiftTestingInject.dylib` passes to Swift
/// Testing as `eventStreamOutputPath` (event stream version 0).
pub const XCLOOM_ST_EVENT_STREAM_ENV: &str = "XCLOOM_ST_EVENT_STREAM_PATH";

/// Environment variable XCTest reads before running a bundle's Swift Testing tests itself;
/// `0` leaves them to XCLoom's runner, which writes an event stream.
pub const SWIFT_TESTING_IN_XCTEST_ENV: &str = "SWIFT_TESTING_ENABLED";

/// Command-line arguments that make the cached runner write a version 0 event stream.
pub fn swift_testing_event_stream_args(path: &Path) -> [std::ffi::OsString; 4] {
    [
        "--event-stream-output-path".into(),
        path.as_os_str().to_owned(),
        "--event-stream-version".into(),
        "0".into(),
    ]
}

const SWIFT_TESTING_RUNNER_SOURCE: &str = include_str!("swift_testing_runner/Runner.swift");

const SWIFT_TESTING_INJECT_SWIFT_SOURCE: &str = include_str!("swift_testing_runner/Inject.swift");

const SWIFT_TESTING_INJECT_CTOR_C_SOURCE: &str = include_str!("swift_testing_runner/InjectCtor.c");

const XCTEST_HOST_INJECT_SWIFT_SOURCE: &str =
    include_str!("swift_testing_runner/XCTestInject.swift");

const XCTEST_HOST_INJECT_CTOR_C_SOURCE: &str =
    include_str!("swift_testing_runner/XCTestInjectCtor.c");

fn runner_target_triple(platform: ApplePlatform) -> Option<&'static str> {
    let host_arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    match (platform, host_arch) {
        (ApplePlatform::MacOs, "arm64") => Some("arm64-apple-macos14.0"),
        (ApplePlatform::MacOs, _) => Some("x86_64-apple-macos14.0"),
        (ApplePlatform::IosSimulator, "arm64") => Some("arm64-apple-ios17.0-simulator"),
        (ApplePlatform::IosSimulator, _) => Some("x86_64-apple-ios17.0-simulator"),
        _ => None,
    }
}

pub(crate) fn swift_testing_runner_cache_key(
    platform: ApplePlatform,
    triple: &str,
    swift_version: &str,
    sdk_build_version: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-swift-testing-runner-v1\0");
    h.update(platform.as_str().as_bytes());
    h.update(b"\0");
    h.update(triple.as_bytes());
    h.update(b"\0");
    h.update(swift_version.as_bytes());
    h.update(b"\0");
    h.update(sdk_build_version.as_bytes());
    h.update(b"\0");
    h.update(SWIFT_TESTING_RUNNER_SOURCE.as_bytes());
    let digest = hex::encode(h.finalize());
    digest[..16].to_string()
}

/// Compile (once per toolchain + platform) and return the cached native Swift Testing runner
/// executable that `dlopen`s an `.xctest` Mach-O binary via `XCLOOM_TEST_BUNDLE_PATH` and delegates
/// directly to `Testing.__swiftPMEntryPoint(passing: nil)` so `--filter` works identically on macOS
/// and iOS Simulator.
///
/// Returns `Ok(None)` when the active Xcode SDK does not ship `Testing.framework` or the target
/// platform is unsupported.
pub(crate) fn ensure_swift_testing_runner_bin(
    tc: &MacosDirectToolchain,
    cache_dir: &Path,
) -> Result<Option<PathBuf>> {
    let Some(triple) = runner_target_triple(tc.platform) else {
        return Ok(None);
    };
    let testing_fw = tc
        .platform_dev_dir
        .join("Library/Frameworks/Testing.framework");
    if !testing_fw.exists() {
        return Ok(None);
    }

    let key = swift_testing_runner_cache_key(
        tc.platform,
        triple,
        &tc.swift_version,
        &tc.sdk_build_version,
    );
    let runner_dir = cache_dir.join("swift-testing-runner");
    let bin_path = runner_dir.join(format!("xcloom-st-runner-{key}"));
    if bin_path.is_file() {
        return Ok(Some(bin_path));
    }

    fs::create_dir_all(&runner_dir)
        .with_context(|| format!("creating {}", runner_dir.display()))?;
    let pid = std::process::id();
    let src_path = runner_dir.join(format!("Runner-{key}-{pid}.swift"));
    let tmp_bin = runner_dir.join(format!("xcloom-st-runner-{key}-{pid}.tmp"));
    fs::write(&src_path, SWIFT_TESTING_RUNNER_SOURCE)
        .with_context(|| format!("writing {}", src_path.display()))?;

    let fw_dir = tc.platform_dev_dir.join("Library/Frameworks");
    let usr_lib_dir = tc.platform_dev_dir.join("usr/lib");
    let out = Command::new(&tc.swiftc_bin)
        .env_remove("SDKROOT")
        .env_remove("CPATH")
        .env_remove("LIBRARY_PATH")
        .args(["-target", triple, "-sdk"])
        .arg(&tc.sdk_path)
        .arg("-F")
        .arg(&fw_dir)
        .arg("-I")
        .arg(&usr_lib_dir)
        .arg("-L")
        .arg(&usr_lib_dir)
        .args([
            "-framework",
            "Foundation",
            "-framework",
            "Testing",
            "-parse-as-library",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&tmp_bin)
        .output()
        .context("compiling cached XCLoomSwiftTestingRunner helper")?;
    let _ = fs::remove_file(&src_path);
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_bin);
        bail!(
            "compiling XCLoomSwiftTestingRunner for {triple} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let _ = Command::new("/usr/bin/codesign")
        .args(["-f", "-s", "-"])
        .arg(&tmp_bin)
        .output();

    if let Err(err) = fs::rename(&tmp_bin, &bin_path) {
        let _ = fs::remove_file(&tmp_bin);
        if bin_path.is_file() {
            return Ok(Some(bin_path));
        }
        return Err(err).with_context(|| {
            format!(
                "installing cached Swift Testing runner {}",
                bin_path.display()
            )
        });
    }
    Ok(Some(bin_path))
}

pub(crate) fn swift_testing_inject_cache_key(
    platform: ApplePlatform,
    triple: &str,
    swift_version: &str,
    sdk_build_version: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-swift-testing-inject-v1\0");
    h.update(platform.as_str().as_bytes());
    h.update(b"\0");
    h.update(triple.as_bytes());
    h.update(b"\0");
    h.update(swift_version.as_bytes());
    h.update(b"\0");
    h.update(sdk_build_version.as_bytes());
    h.update(b"\0");
    h.update(SWIFT_TESTING_INJECT_SWIFT_SOURCE.as_bytes());
    h.update(b"\0");
    h.update(SWIFT_TESTING_INJECT_CTOR_C_SOURCE.as_bytes());
    let digest = hex::encode(h.finalize());
    digest[..16].to_string()
}

struct InjectDylibSpec<'a> {
    label: &'a str,
    required_framework: &'a str,
    dylib_prefix: &'a str,
    swift_stem: &'a str,
    ctor_stem: &'a str,
    swift_source: &'a str,
    ctor_source: &'a str,
    link_framework: &'a str,
    add_private_frameworks_rpath: bool,
}

fn ensure_cached_inject_dylib(
    tc: &MacosDirectToolchain,
    cache_dir: &Path,
    key: &str,
    spec: &InjectDylibSpec<'_>,
) -> Result<Option<PathBuf>> {
    let Some(triple) = runner_target_triple(tc.platform) else {
        return Ok(None);
    };
    let req_fw = tc
        .platform_dev_dir
        .join("Library/Frameworks")
        .join(spec.required_framework);
    if !req_fw.exists() {
        return Ok(None);
    }

    let runner_dir = cache_dir.join("swift-testing-runner");
    let dylib_path = runner_dir.join(format!("{}-{key}.dylib", spec.dylib_prefix));
    if dylib_path.is_file() {
        return Ok(Some(dylib_path));
    }

    fs::create_dir_all(&runner_dir)
        .with_context(|| format!("creating {}", runner_dir.display()))?;
    let pid = std::process::id();
    let swift_src = runner_dir.join(format!("{}-{key}-{pid}.swift", spec.swift_stem));
    let ctor_src = runner_dir.join(format!("{}-{key}-{pid}.c", spec.ctor_stem));
    let swift_obj = runner_dir.join(format!("{}-{key}-{pid}.swift.o", spec.swift_stem));
    let ctor_obj = runner_dir.join(format!("{}-{key}-{pid}.c.o", spec.ctor_stem));
    let tmp_dylib = runner_dir.join(format!("{}-{key}-{pid}.tmp.dylib", spec.dylib_prefix));

    fs::write(&swift_src, spec.swift_source)
        .with_context(|| format!("writing {}", swift_src.display()))?;
    fs::write(&ctor_src, spec.ctor_source)
        .with_context(|| format!("writing {}", ctor_src.display()))?;

    let fw_dir = tc.platform_dev_dir.join("Library/Frameworks");
    let pfw_dir = tc.platform_dev_dir.join("Library/PrivateFrameworks");
    let usr_lib_dir = tc.platform_dev_dir.join("usr/lib");
    let plat_subdir = tc.sdk_target().sdk_platform_name();
    let tc_swift_plat_lib = tc.toolchain_usr_dir.join("lib/swift").join(plat_subdir);

    let cleanup = || {
        let _ = fs::remove_file(&swift_src);
        let _ = fs::remove_file(&ctor_src);
        let _ = fs::remove_file(&swift_obj);
        let _ = fs::remove_file(&ctor_obj);
    };

    let swift_out = Command::new(&tc.swiftc_bin)
        .env_remove("SDKROOT")
        .env_remove("CPATH")
        .env_remove("LIBRARY_PATH")
        .args(["-c", "-parse-as-library", "-target", triple, "-sdk"])
        .arg(&tc.sdk_path)
        .arg("-F")
        .arg(&fw_dir)
        .arg("-I")
        .arg(&usr_lib_dir)
        .arg(&swift_src)
        .arg("-o")
        .arg(&swift_obj)
        .output()
        .with_context(|| format!("compiling cached {} Swift object", spec.label))?;
    if !swift_out.status.success() {
        cleanup();
        bail!(
            "compiling {} Swift object for {triple} failed: {}",
            spec.label,
            String::from_utf8_lossy(&swift_out.stderr).trim()
        );
    }

    let c_out = Command::new(&tc.clang_bin)
        .env_remove("SDKROOT")
        .env_remove("CPATH")
        .env_remove("LIBRARY_PATH")
        .args(["-c", "-target", triple, "-isysroot"])
        .arg(&tc.sdk_path)
        .arg(&ctor_src)
        .arg("-o")
        .arg(&ctor_obj)
        .output()
        .with_context(|| format!("compiling cached {} constructor object", spec.label))?;
    if !c_out.status.success() {
        cleanup();
        bail!(
            "compiling {} constructor for {triple} failed: {}",
            spec.label,
            String::from_utf8_lossy(&c_out.stderr).trim()
        );
    }

    let mut link_cmd = Command::new(&tc.clang_bin);
    link_cmd
        .env_remove("SDKROOT")
        .env_remove("CPATH")
        .env_remove("LIBRARY_PATH")
        .args(["-dynamiclib", "-target", triple, "-isysroot"])
        .arg(&tc.sdk_path)
        .arg("-L")
        .arg(tc.sdk_path.join("usr/lib/swift"));
    if tc_swift_plat_lib.is_dir() {
        link_cmd.arg("-L").arg(&tc_swift_plat_lib);
    }
    link_cmd.arg("-F").arg(&fw_dir);
    if spec.add_private_frameworks_rpath && pfw_dir.is_dir() {
        link_cmd.arg("-F").arg(&pfw_dir);
    }
    link_cmd
        .arg("-L")
        .arg(&usr_lib_dir)
        .args([
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "/usr/lib/swift",
            "-Xlinker",
            "-rpath",
            "-Xlinker",
        ])
        .arg(&fw_dir);
    if spec.add_private_frameworks_rpath && pfw_dir.is_dir() {
        link_cmd
            .args(["-Xlinker", "-rpath", "-Xlinker"])
            .arg(&pfw_dir);
    }
    link_cmd
        .args(["-Xlinker", "-rpath", "-Xlinker"])
        .arg(&usr_lib_dir)
        .args([
            "-framework",
            "Foundation",
            "-framework",
            spec.link_framework,
        ])
        .arg(&swift_obj)
        .arg(&ctor_obj)
        .arg("-o")
        .arg(&tmp_dylib);
    let link_out = link_cmd
        .output()
        .with_context(|| format!("linking cached {} dylib", spec.label))?;
    cleanup();
    if !link_out.status.success() {
        let _ = fs::remove_file(&tmp_dylib);
        bail!(
            "linking {} dylib for {triple} failed: {}",
            spec.label,
            String::from_utf8_lossy(&link_out.stderr).trim()
        );
    }

    let _ = Command::new("/usr/bin/codesign")
        .args(["-f", "-s", "-"])
        .arg(&tmp_dylib)
        .output();

    if let Err(err) = fs::rename(&tmp_dylib, &dylib_path) {
        let _ = fs::remove_file(&tmp_dylib);
        if dylib_path.is_file() {
            return Ok(Some(dylib_path));
        }
        return Err(err).with_context(|| {
            format!(
                "installing cached {} dylib {}",
                spec.label,
                dylib_path.display()
            )
        });
    }
    Ok(Some(dylib_path))
}

/// Compile (once per toolchain + platform) and return a cached self-contained `.dylib` that can be
/// injected into a `TEST_HOST` app process via `DYLD_INSERT_LIBRARIES` to `dlopen` an `.xctest`
/// Mach-O binary (`XCLOOM_TEST_BUNDLE_PATH`) and execute filtered Swift Testing `@Test` cases via
/// `Testing.__swiftPMEntryPoint(passing:)` using `XCLOOM_ST_FILTERS`.
pub(crate) fn ensure_swift_testing_inject_dylib(
    tc: &MacosDirectToolchain,
    cache_dir: &Path,
) -> Result<Option<PathBuf>> {
    let Some(triple) = runner_target_triple(tc.platform) else {
        return Ok(None);
    };
    let key = swift_testing_inject_cache_key(
        tc.platform,
        triple,
        &tc.swift_version,
        &tc.sdk_build_version,
    );
    ensure_cached_inject_dylib(
        tc,
        cache_dir,
        &key,
        &InjectDylibSpec {
            label: "XCLoomSwiftTestingInject",
            required_framework: "Testing.framework",
            dylib_prefix: "libxcloom-st-inject",
            swift_stem: "Inject",
            ctor_stem: "InjectCtor",
            swift_source: SWIFT_TESTING_INJECT_SWIFT_SOURCE,
            ctor_source: SWIFT_TESTING_INJECT_CTOR_C_SOURCE,
            link_framework: "Testing",
            add_private_frameworks_rpath: false,
        },
    )
}

pub(crate) fn xctest_host_inject_cache_key(
    platform: ApplePlatform,
    triple: &str,
    swift_version: &str,
    sdk_build_version: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-xctest-host-inject-v1\0");
    h.update(platform.as_str().as_bytes());
    h.update(b"\0");
    h.update(triple.as_bytes());
    h.update(b"\0");
    h.update(swift_version.as_bytes());
    h.update(b"\0");
    h.update(sdk_build_version.as_bytes());
    h.update(b"\0");
    h.update(XCTEST_HOST_INJECT_SWIFT_SOURCE.as_bytes());
    h.update(b"\0");
    h.update(XCTEST_HOST_INJECT_CTOR_C_SOURCE.as_bytes());
    let digest = hex::encode(h.finalize());
    digest[..16].to_string()
}

/// Compile (once per toolchain + platform) and return a cached `.dylib` injected into a hosted
/// iOS Simulator `TEST_HOST` app launched via `xcrun simctl launch --console`.
///
/// Waits for `UIApplicationDidBecomeActiveNotification` (with bounded fallback for headless hosts)
/// so foreground scenes and `keyWindow` match `xcodebuild test`, observes exact `XCTestCase`
/// pass/fail/skip counts via `XCTestObservationCenter`, atomically writes the structured status
/// JSON to `XCLOOM_HOSTED_TEST_STATUS_PATH`, and runs `_XCTestMain`.
pub(crate) fn ensure_xctest_host_inject_dylib(
    tc: &MacosDirectToolchain,
    cache_dir: &Path,
) -> Result<Option<PathBuf>> {
    let Some(triple) = runner_target_triple(tc.platform) else {
        return Ok(None);
    };
    let key = xctest_host_inject_cache_key(
        tc.platform,
        triple,
        &tc.swift_version,
        &tc.sdk_build_version,
    );
    ensure_cached_inject_dylib(
        tc,
        cache_dir,
        &key,
        &InjectDylibSpec {
            label: "XCLoomXCTestHostInject",
            required_framework: "XCTest.framework",
            dylib_prefix: "libxcloom-xctest-inject",
            swift_stem: "XCTestInject",
            ctor_stem: "XCTestInjectCtor",
            swift_source: XCTEST_HOST_INJECT_SWIFT_SOURCE,
            ctor_source: XCTEST_HOST_INJECT_CTOR_C_SOURCE,
            link_framework: "XCTest",
            add_private_frameworks_rpath: true,
        },
    )
}

/// Convert a canonical XCLoom test filter (`Target/Suite/func()`, `Suite/func`, `Target/func()`,
/// or bare `func`) into a Swift Testing `--filter <regex>` pattern that matches Swift Testing's
/// `Module.Suite/func()` and `Module.func()` symbolic IDs without regex injection.
pub fn format_swift_testing_filter_regex(raw_filter: &str) -> String {
    let trimmed = raw_filter.trim().trim_end_matches("()").trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let segs: Vec<&str> = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(trimmed.len() + 16);
    for (idx, seg) in segs.iter().enumerate() {
        if idx > 0 {
            out.push_str("[./]");
        }
        for ch in seg.chars() {
            match ch {
                '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
                | '\\' => {
                    out.push('\\');
                    out.push(ch);
                }
                _ => out.push(ch),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_swift_testing_filters_safely_for_module_suite_and_bare_ids() {
        assert_eq!(
            format_swift_testing_filter_regex("DemoTests/MathSuite/addsCorrectly()"),
            "DemoTests[./]MathSuite[./]addsCorrectly"
        );
        assert_eq!(
            format_swift_testing_filter_regex("DemoTests/topLevelCheck()"),
            "DemoTests[./]topLevelCheck"
        );
        assert_eq!(
            format_swift_testing_filter_regex("MathSuite/addsCorrectly"),
            "MathSuite[./]addsCorrectly"
        );
        assert_eq!(
            format_swift_testing_filter_regex("DemoTests.MathSuite/adds(a:b:)"),
            r"DemoTests\.MathSuite[./]adds\(a:b:\)"
        );
    }

    #[test]
    fn swift_testing_runner_cache_key_changes_with_platform_and_toolchain() {
        let k1 = swift_testing_runner_cache_key(
            ApplePlatform::MacOs,
            "arm64-apple-macos14.0",
            "6.4",
            "25G83",
        );
        let k2 = swift_testing_runner_cache_key(
            ApplePlatform::IosSimulator,
            "arm64-apple-ios17.0-simulator",
            "6.4",
            "25G83",
        );
        let k3 = swift_testing_runner_cache_key(
            ApplePlatform::MacOs,
            "arm64-apple-macos14.0",
            "6.5",
            "25G83",
        );
        assert_eq!(k1.len(), 16);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);

        let i1 = swift_testing_inject_cache_key(
            ApplePlatform::IosSimulator,
            "arm64-apple-ios17.0-simulator",
            "6.4",
            "25G83",
        );
        let i2 = swift_testing_inject_cache_key(
            ApplePlatform::MacOs,
            "arm64-apple-macos14.0",
            "6.4",
            "25G83",
        );
        assert_eq!(i1.len(), 16);
        assert_ne!(i1, i2);
        assert_ne!(i1, k2);
    }

    #[test]
    fn inject_source_guards_fallback_timer_with_cancellable_work_item_and_app_check() {
        assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("DispatchWorkItem"));
        assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("work?.cancel()"));
        assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE
            .contains("NotificationCenter.default.removeObserver(obs)"));
        assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE
            .contains(r#"NSClassFromString("UIApplication") != nil"#));
        assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE
            .contains(r#"NSClassFromString("NSApplication") != nil"#));
        assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("XCLOOM_ST_LAUNCH_FALLBACK_MS"));
        assert!(
            !SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains(".milliseconds(350)) {"),
            "must not schedule an unguarded 350ms fallback timer on UIKit apps"
        );
        assert!(
            !SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("DispatchQueue.main.async {"),
            "must not race NSApplicationDidFinishLaunchingNotification with an immediate async block"
        );
    }
}
