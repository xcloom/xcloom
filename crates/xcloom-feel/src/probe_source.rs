use crate::report::MetricState;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default 120Hz ProMotion frame budget in milliseconds.
pub const DEFAULT_HITCH_BUDGET_120HZ_MS: f64 = 8.33;

/// Standard 60Hz frame budget in milliseconds.
pub const DEFAULT_HITCH_BUDGET_60HZ_MS: f64 = 16.67;

/// Standalone Darwin C runtime probe (`runtime/feel_probe.c`) compiled into `libXCLoomFeelProbe.dylib`.
pub const XCLOOM_FEEL_PROBE_C: &str = include_str!("../runtime/feel_probe.c");

/// Standalone non-swizzle iOS Simulator `CADisplayLink` geometry sensor (`runtime/scroll_sensor.m`).
pub const XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC: &str = include_str!("../runtime/scroll_sensor.m");

/// Standalone lock-free SanitizerCoverage function-entry counter runtime (`runtime/sancov_body_rt.c`).
pub const XCLOOM_FEEL_SANCOV_BODY_RT_C: &str = include_str!("../runtime/sancov_body_rt.c");

/// Objective-C runtime mutation symbols strictly forbidden from `libXCLoomFeelProbe.dylib`.
pub const FORBIDDEN_OBJC_MUTATION_SYMBOLS: &[&str] = &[
    "method_exchangeImplementations",
    "method_setImplementation",
    "class_replaceMethod",
    "class_addMethod",
    "objc_allocateClassPair",
    "objc_registerClassPair",
    "objc_disposeClassPair",
    "object_setClass",
    "objc_setAssociatedObject",
    "objc_getAssociatedObject",
];

/// Swift compiler flags enabling function-entry SanitizerCoverage + PC table without `trace-cmp`.
///
/// Verified on Swift 6.4 (`nm -u`): emits references ONLY to `___sanitizer_cov_trace_pc_guard`,
/// `___sanitizer_cov_trace_pc_guard_init`, and `___sanitizer_cov_pcs_init`.
pub fn feel_body_coverage_swift_flags() -> Vec<String> {
    vec![
        "-sanitize=fuzzer-no-link".to_string(),
        "-sanitize-coverage=func".to_string(),
        "-Xllvm".to_string(),
        "-sanitizer-coverage-pc-table=1".to_string(),
    ]
}

/// Clang C/ObjC/C++ flags enabling function-entry SanitizerCoverage + PC table without `trace-cmp`.
pub fn feel_body_coverage_clang_flags() -> Vec<String> {
    vec!["-fsanitize-coverage=func,trace-pc-guard,pc-table".to_string()]
}

/// Inspect undefined symbols imported by a compiled probe `.dylib` using `/usr/bin/nm -u`.
pub fn inspect_probe_undefined_symbols_nm(dylib_path: &Path) -> Result<Vec<String>> {
    let out = Command::new("/usr/bin/nm")
        .args(["-u"])
        .arg(dylib_path)
        .output()
        .with_context(|| format!("invoking /usr/bin/nm -u on {}", dylib_path.display()))?;
    if !out.status.success() {
        bail!(
            "nm -u failed on {}: {}",
            dylib_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

/// Assert that a compiled probe's undefined symbol list contains ZERO Objective-C runtime
/// mutation / swizzling / dynamic subclassing / associated-object symbols.
pub fn assert_zero_objc_mutation_symbols(undefined_symbols: &[String]) -> Result<()> {
    let mut violations = Vec::new();
    for raw in undefined_symbols {
        let trimmed = raw.trim();
        let stripped = trimmed.trim_start_matches('_');
        for &forbidden in FORBIDDEN_OBJC_MUTATION_SYMBOLS {
            if stripped == forbidden || trimmed == forbidden || stripped.starts_with(forbidden) {
                violations.push(trimmed.to_string());
                break;
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "XCLOOM-FEEL-UNSAFE-OBJC-MUTATION: probe imports forbidden ObjC runtime mutation symbol(s): {:?}",
            violations
        );
    }
    Ok(())
}

fn lowercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute the deterministic SHA-256 hex digest of the macOS probe source for the current arch.
pub fn probe_source_sha256() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-feel-probe-v2\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_FEEL_PROBE_C.as_bytes());
    lowercase_hex(&hasher.finalize())
}

/// Compute the deterministic SHA-256 hex digest of the iOS Simulator probe with the non-swizzle
/// `CADisplayLink` scroll-jump sensor enabled.
pub fn probe_ios_simulator_source_sha256() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-feel-probe-iossim-scroll-v2\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_FEEL_PROBE_C.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC.as_bytes());
    lowercase_hex(&hasher.finalize())
}

/// Compute the deterministic SHA-256 hex digest of `sancov_body_rt.c` for the given platform.
pub fn sancov_runtime_source_sha256(platform: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-feel-sancov-rt-v1\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(platform.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_FEEL_SANCOV_BODY_RT_C.as_bytes());
    lowercase_hex(&hasher.finalize())
}

/// Validate the requested target platform for `libXCLoomFeelProbe.dylib` / `sancov_body_rt.o`.
///
/// Supports `macos` and `ios-simulator`. Requesting `ios`, `ios-device`, or any other target
/// returns `XCLOOM-FEEL-PLATFORM-UNSUPPORTED`.
pub fn validate_feel_probe_platform(platform: &str) -> Result<&'static str> {
    match platform.trim().to_ascii_lowercase().as_str() {
        "macos" => Ok("macos"),
        "ios-simulator" => Ok("ios-simulator"),
        "ios" | "ios-device" => bail!(
            "XCLOOM-FEEL-PLATFORM-UNSUPPORTED: libXCLoomFeelProbe.dylib targets `macos` and `ios-simulator` only (`--platform macos|ios-simulator`); '{platform}' is not supported"
        ),
        other => bail!(
            "XCLOOM-FEEL-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'; libXCLoomFeelProbe.dylib targets `macos` and `ios-simulator`"
        ),
    }
}

/// Compile and SHA-256 cache `sancov_body_rt-<platform>-<hash>.o` ready to link into `.dev`
/// `direct_macos` or iOS Simulator targets built with [`feel_body_coverage_swift_flags`].
pub fn compile_feel_sancov_runtime_object(cache_dir: &Path, platform: &str) -> Result<PathBuf> {
    let canonical_platform = validate_feel_probe_platform(platform)?;
    if !cfg!(target_os = "macos") {
        bail!("compiling sancov_body_rt.o for '{canonical_platform}' requires macOS with clang");
    }

    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => bail!("unsupported host architecture for sancov_body_rt.o: {other}"),
    };

    fs::create_dir_all(cache_dir)
        .with_context(|| format!("creating sancov runtime cache dir {}", cache_dir.display()))?;

    let digest = sancov_runtime_source_sha256(canonical_platform);
    let short_hash = &digest[..16];
    let filename = format!("xcloom_sancov_body_rt-{canonical_platform}-{short_hash}.o");
    let cached_path = cache_dir.join(&filename);
    if cached_path.is_file()
        && let Ok(meta) = fs::metadata(&cached_path)
        && meta.len() > 0
    {
        return Ok(cached_path);
    }

    let unique = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let build_dir = cache_dir.join(format!(
        ".feel-sancov-build-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&build_dir)
        .with_context(|| format!("creating scratch build dir {}", build_dir.display()))?;

    let result = (|| -> Result<PathBuf> {
        let src_path = build_dir.join("sancov_body_rt.c");
        let tmp_obj = build_dir.join(&filename);
        fs::write(&src_path, XCLOOM_FEEL_SANCOV_BODY_RT_C)
            .with_context(|| format!("writing {}", src_path.display()))?;

        let output = if canonical_platform == "ios-simulator" {
            let sdk_out = Command::new("/usr/bin/xcrun")
                .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
                .output()
                .context("resolving iphonesimulator SDK path via xcrun")?;
            if !sdk_out.status.success() {
                bail!(
                    "xcrun --sdk iphonesimulator --show-sdk-path failed: {}",
                    String::from_utf8_lossy(&sdk_out.stderr).trim()
                );
            }
            let sdk_str = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
            let target_triple = format!("{arch}-apple-ios17.0-simulator");
            Command::new("/usr/bin/xcrun")
                .args([
                    "--sdk",
                    "iphonesimulator",
                    "clang",
                    "-c",
                    "-target",
                    &target_triple,
                    "-isysroot",
                    &sdk_str,
                    "-O2",
                    "-g",
                    "-fno-omit-frame-pointer",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-o",
                ])
                .arg(&tmp_obj)
                .arg(&src_path)
                .output()
                .context("invoking xcrun clang for iphonesimulator sancov_body_rt.o")?
        } else {
            Command::new("clang")
                .args([
                    "-c",
                    "-O2",
                    "-g",
                    "-fno-omit-frame-pointer",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-o",
                ])
                .arg(&tmp_obj)
                .arg(&src_path)
                .output()
                .context("invoking clang for macos sancov_body_rt.o")?
        };

        if !output.status.success() {
            bail!(
                "clang failed compiling sancov_body_rt.c (status {}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }

        if let Err(err) = fs::rename(&tmp_obj, &cached_path)
            && !cached_path.is_file()
        {
            return Err(err).with_context(|| {
                format!("moving {} to {}", tmp_obj.display(), cached_path.display())
            });
        }
        Ok(cached_path)
    })();

    let _ = fs::remove_dir_all(&build_dir);
    result
}

/// Compile and SHA-256 cache `libXCLoomFeelProbe-<hash>.dylib` for the requested platform.
pub fn compile_feel_probe_dylib_for_platform(cache_dir: &Path, platform: &str) -> Result<PathBuf> {
    match validate_feel_probe_platform(platform)? {
        "macos" => compile_feel_probe_dylib(cache_dir),
        "ios-simulator" => compile_feel_scroll_probe_dylib_ios_simulator(cache_dir),
        other => bail!("XCLOOM-FEEL-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'"),
    }
}

/// Compile, ad-hoc sign, `otool -l` verify (`LC_BUILD_VERSION` platform 7 / `IOSSIMULATOR`), and
/// `nm -u` verify (zero Objective-C runtime mutation / swizzling imports) the iOS Simulator feel
/// probe with the crash-free `CADisplayLink` read-only `UIScrollView` geometry-snapshot sensor.
pub fn compile_feel_scroll_probe_dylib_ios_simulator(cache_dir: &Path) -> Result<PathBuf> {
    if !cfg!(target_os = "macos") {
        bail!("compiling iphonesimulator libXCLoomFeelProbe.dylib requires macOS with Xcode");
    }

    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => bail!("unsupported host architecture for iOS Simulator feel probe: {other}"),
    };

    fs::create_dir_all(cache_dir)
        .with_context(|| format!("creating feel probe cache dir {}", cache_dir.display()))?;

    let digest = probe_ios_simulator_source_sha256();
    let short_hash = &digest[..16];
    let filename = format!("libXCLoomFeelProbe-iossim-{short_hash}.dylib");
    let cached_path = cache_dir.join(&filename);
    if cached_path.is_file()
        && let Ok(meta) = fs::metadata(&cached_path)
        && meta.len() > 0
    {
        return Ok(cached_path);
    }

    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .context("resolving iphonesimulator SDK path via xcrun")?;
    if !sdk_out.status.success() {
        bail!(
            "xcrun --sdk iphonesimulator --show-sdk-path failed: {}",
            String::from_utf8_lossy(&sdk_out.stderr).trim()
        );
    }
    let sdk_str = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    if sdk_str.is_empty() || !Path::new(&sdk_str).is_dir() {
        bail!("iphonesimulator SDK directory not found at '{sdk_str}'");
    }

    let target_triple = format!("{arch}-apple-ios17.0-simulator");
    let unique = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let build_dir = cache_dir.join(format!(
        ".feel-iossim-build-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&build_dir)
        .with_context(|| format!("creating scratch build dir {}", build_dir.display()))?;

    let result = (|| -> Result<PathBuf> {
        let c_src_path = build_dir.join("xcloom_feel_probe.c");
        let objc_src_path = build_dir.join("xcloom_feel_scroll_sensor.m");
        let tmp_dylib = build_dir.join(&filename);
        fs::write(&c_src_path, XCLOOM_FEEL_PROBE_C)
            .with_context(|| format!("writing {}", c_src_path.display()))?;
        fs::write(&objc_src_path, XCLOOM_FEEL_SCROLL_SENSOR_IOS_OBJC)
            .with_context(|| format!("writing {}", objc_src_path.display()))?;

        let output = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk",
                "iphonesimulator",
                "clang",
                "-dynamiclib",
                "-target",
                &target_triple,
                "-isysroot",
                &sdk_str,
                "-O2",
                "-g",
                "-fno-omit-frame-pointer",
                "-DXCLOOM_FEEL_ENABLE_SCROLL_SENSOR=1",
                "-DXCLOOM_FEEL_HAS_QOS_SIGACTION=1",
                "-fobjc-arc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fvisibility=default",
                "-framework",
                "CoreFoundation",
                "-framework",
                "CoreGraphics",
                "-framework",
                "Foundation",
                "-framework",
                "UIKit",
                "-framework",
                "QuartzCore",
                "-install_name",
                "@rpath/libXCLoomFeelProbe.dylib",
                "-o",
            ])
            .arg(&tmp_dylib)
            .arg(&c_src_path)
            .arg(&objc_src_path)
            .output()
            .context("invoking xcrun --sdk iphonesimulator clang for libXCLoomFeelProbe.dylib")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "iphonesimulator clang failed compiling libXCLoomFeelProbe.dylib (status {}): {}",
                output.status,
                stderr.trim()
            );
        }

        let sign_out = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&tmp_dylib)
            .output()
            .context("ad-hoc signing iphonesimulator libXCLoomFeelProbe.dylib")?;
        if !sign_out.status.success() {
            bail!(
                "codesign --force --sign - failed on {}: {}",
                tmp_dylib.display(),
                String::from_utf8_lossy(&sign_out.stderr).trim()
            );
        }

        let otool_out = Command::new("/usr/bin/otool")
            .arg("-l")
            .arg(&tmp_dylib)
            .output()
            .context("verifying iphonesimulator Mach-O platform with otool -l")?;
        if !otool_out.status.success() {
            bail!(
                "otool -l failed on {}: {}",
                tmp_dylib.display(),
                String::from_utf8_lossy(&otool_out.stderr).trim()
            );
        }
        let otool_txt = String::from_utf8_lossy(&otool_out.stdout);
        let is_iossim = otool_txt.lines().any(|line| {
            let t = line.trim();
            t == "platform 7"
                || t.starts_with("platform 7 ")
                || t.eq_ignore_ascii_case("platform IOSSIMULATOR")
        });
        if !is_iossim {
            bail!("compiled feel probe did not contain LC_BUILD_VERSION platform 7 (IOSSIMULATOR)");
        }

        let undef_syms = inspect_probe_undefined_symbols_nm(&tmp_dylib)?;
        assert_zero_objc_mutation_symbols(&undef_syms)?;

        if let Err(err) = fs::rename(&tmp_dylib, &cached_path)
            && !cached_path.is_file()
        {
            return Err(err).with_context(|| {
                format!(
                    "moving {} to {}",
                    tmp_dylib.display(),
                    cached_path.display()
                )
            });
        }
        Ok(cached_path)
    })();

    let _rm = fs::remove_dir_all(&build_dir);
    result
}

/// Compile and SHA-256 cache `libXCLoomFeelProbe-<hash>.dylib` inside `cache_dir` (macOS hosts only).
pub fn compile_feel_probe_dylib(cache_dir: &Path) -> Result<PathBuf> {
    if !cfg!(target_os = "macos") {
        bail!("compiling libXCLoomFeelProbe.dylib requires macOS with Apple clang");
    }

    fs::create_dir_all(cache_dir)
        .with_context(|| format!("creating feel probe cache dir {}", cache_dir.display()))?;

    let digest = probe_source_sha256();
    let short_hash = &digest[..16];
    let filename = format!("libXCLoomFeelProbe-{short_hash}.dylib");
    let cached_path = cache_dir.join(&filename);
    if cached_path.is_file()
        && let Ok(meta) = fs::metadata(&cached_path)
        && meta.len() > 0
    {
        return Ok(cached_path);
    }

    let unique = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let build_dir = cache_dir.join(format!(".feel-build-{}-{unique}", std::process::id()));
    fs::create_dir_all(&build_dir)
        .with_context(|| format!("creating scratch build dir {}", build_dir.display()))?;

    let result = (|| -> Result<PathBuf> {
        let src_path = build_dir.join("xcloom_feel_probe.c");
        let tmp_dylib = build_dir.join(&filename);
        fs::write(&src_path, XCLOOM_FEEL_PROBE_C)
            .with_context(|| format!("writing {}", src_path.display()))?;

        let output = Command::new("clang")
            .args([
                "-dynamiclib",
                "-O2",
                "-g",
                "-fno-omit-frame-pointer",
                "-DXCLOOM_FEEL_HAS_QOS_SIGACTION=1",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fvisibility=default",
                "-framework",
                "CoreFoundation",
                "-framework",
                "Foundation",
                "-install_name",
                "@rpath/libXCLoomFeelProbe.dylib",
                "-o",
            ])
            .arg(&tmp_dylib)
            .arg(&src_path)
            .output()
            .context("invoking clang to compile libXCLoomFeelProbe.dylib")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "clang failed compiling libXCLoomFeelProbe.dylib (status {}): {}",
                output.status,
                stderr.trim()
            );
        }

        if let Err(err) = fs::rename(&tmp_dylib, &cached_path)
            && !cached_path.is_file()
        {
            return Err(err).with_context(|| {
                format!(
                    "moving {} to {}",
                    tmp_dylib.display(),
                    cached_path.display()
                )
            });
        }
        Ok(cached_path)
    })();

    let _ = fs::remove_dir_all(&build_dir);
    result
}

/// Build process environment variables for injecting `libXCLoomFeelProbe.dylib`.
pub fn probe_injection_env(
    dylib_path: &Path,
    report_path: &Path,
    hitch_budget_ms: f64,
) -> Vec<(String, String)> {
    vec![
        (
            "DYLD_INSERT_LIBRARIES".to_string(),
            dylib_path.to_string_lossy().into_owned(),
        ),
        (
            "XCLOOM_FEEL_REPORT_PATH".to_string(),
            report_path.to_string_lossy().into_owned(),
        ),
        (
            "XCLOOM_HITCH_BUDGET_MS".to_string(),
            format!("{hitch_budget_ms:.2}"),
        ),
    ]
}

/// Color appearance style in a single-process trait matrix sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorStyle {
    Light,
    Dark,
}

impl ColorStyle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

/// Dynamic Type text size category in a single-process trait matrix sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicTypeSize {
    Large,
    #[serde(rename = "accessibility_xxxl")]
    AccessibilityXXXL,
}

impl DynamicTypeSize {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Large => "large",
            Self::AccessibilityXXXL => "accessibility_xxxl",
        }
    }
}

/// UI layout direction in a single-process trait matrix sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutDirection {
    Ltr,
    Rtl,
}

impl LayoutDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// Single in-process trait override combination executed inside one booted host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraitOverride {
    pub id: String,
    pub style: ColorStyle,
    pub dynamic_type: DynamicTypeSize,
    pub direction: LayoutDirection,
    pub viewport: (u32, u32),
}

/// Wire protocol payload sent to an in-process probe to sweep traits without extra simulators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraitSweepProtocol {
    pub protocol: String,
    pub single_process: bool,
    pub batches: Vec<TraitOverride>,
}

/// Single-process trait matrix generator covering all 8 appearance/type/direction combinations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraitSweepMatrix {
    pub viewport: (u32, u32),
    pub overrides: Vec<TraitOverride>,
}

impl TraitSweepMatrix {
    /// Generate the standard 8-combination trait matrix `(Light|Dark) x (Large|AccessibilityXXXL) x (LTR|RTL)`.
    pub fn standard(viewport: (u32, u32)) -> Self {
        let mut overrides = Vec::with_capacity(8);
        for style in [ColorStyle::Light, ColorStyle::Dark] {
            for dynamic_type in [DynamicTypeSize::Large, DynamicTypeSize::AccessibilityXXXL] {
                for direction in [LayoutDirection::Ltr, LayoutDirection::Rtl] {
                    let id = format!(
                        "{}-{}-{}-{}x{}",
                        style.as_str(),
                        dynamic_type.as_str(),
                        direction.as_str(),
                        viewport.0,
                        viewport.1
                    );
                    overrides.push(TraitOverride {
                        id,
                        style,
                        dynamic_type,
                        direction,
                        viewport,
                    });
                }
            }
        }
        Self {
            viewport,
            overrides,
        }
    }

    /// Generate a single-process sweep across multiple viewports (8 combinations per viewport).
    pub fn with_viewports(viewports: &[(u32, u32)]) -> Self {
        let primary = viewports.first().copied().unwrap_or((393, 852));
        let mut overrides = Vec::with_capacity(viewports.len().saturating_mul(8));
        for &vp in viewports {
            overrides.extend(Self::standard(vp).overrides);
        }
        Self {
            viewport: primary,
            overrides,
        }
    }

    /// Encode this matrix as a compact single-process probe protocol payload.
    pub fn to_protocol(&self) -> TraitSweepProtocol {
        TraitSweepProtocol {
            protocol: "xcloom.feel.trait_sweep.v1".to_string(),
            single_process: true,
            batches: self.overrides.clone(),
        }
    }

    /// Serialize this matrix as compact JSON for `XCLOOM_FEEL_TRAIT_SWEEP_JSON`.
    pub fn to_probe_protocol_json(&self) -> Result<String> {
        serde_json::to_string(&self.to_protocol()).context("serializing TraitSweepProtocol JSON")
    }
}

/// Frame-pair input bar and keyboard edge coordinates in points.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyboardGeometrySample {
    pub frame_index: usize,
    pub timestamp_ms: f64,
    pub input_bottom_y: f64,
    pub keyboard_top_y: f64,
    pub keyboard_visible: bool,
}

/// Classification of a keyboard-to-input-accessory geometry mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardDetachKind {
    DetachedGap,
    OverlapCollision,
}

/// Violation emitted when `|keyboard_top_y - input_bottom_y|` exceeds the allowed tolerance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyboardDetachViolation {
    pub code: String,
    pub frame_index: usize,
    pub timestamp_ms: f64,
    pub input_bottom_y: f64,
    pub keyboard_top_y: f64,
    pub gap_pt: f64,
    pub kind: KeyboardDetachKind,
}

/// Measured keyboard geometry tracking report across visible keyboard frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyboardDetachReport {
    pub visible_frame_count: usize,
    pub max_abs_gap_pt: f64,
    pub violations: Vec<KeyboardDetachViolation>,
}

impl KeyboardDetachReport {
    pub fn is_attached(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Validate frame-pair input bar bottom (`input_bottom_y`) against keyboard top (`keyboard_top_y`).
pub fn validate_keyboard_detach_gap(
    samples: &[KeyboardGeometrySample],
    max_allowed_gap_pt: f64,
) -> MetricState<KeyboardDetachReport> {
    if !max_allowed_gap_pt.is_finite() || max_allowed_gap_pt < 0.0 {
        return MetricState::unavailable(format!(
            "invalid max_allowed_gap_pt ({max_allowed_gap_pt}); expected finite value >= 0.0"
        ));
    }

    if samples.is_empty() {
        return MetricState::unavailable(
            "keyboard detach validation requires at least 1 geometry sample; received 0",
        );
    }

    let mut visible_frame_count = 0usize;
    let mut max_abs_gap_pt = 0.0f64;
    let mut violations = Vec::new();

    for sample in samples {
        if !sample.keyboard_visible {
            continue;
        }
        if !sample.input_bottom_y.is_finite()
            || !sample.keyboard_top_y.is_finite()
            || !sample.timestamp_ms.is_finite()
        {
            return MetricState::unavailable(format!(
                "non-finite keyboard geometry sample at frame {}",
                sample.frame_index
            ));
        }

        visible_frame_count += 1;
        let signed_gap = sample.keyboard_top_y - sample.input_bottom_y;
        let abs_gap = signed_gap.abs();
        if abs_gap > max_abs_gap_pt {
            max_abs_gap_pt = abs_gap;
        }

        if abs_gap > max_allowed_gap_pt {
            let kind = if signed_gap > 0.0 {
                KeyboardDetachKind::DetachedGap
            } else {
                KeyboardDetachKind::OverlapCollision
            };
            violations.push(KeyboardDetachViolation {
                code: "KEYBOARD_DETACH_GAP".to_string(),
                frame_index: sample.frame_index,
                timestamp_ms: sample.timestamp_ms,
                input_bottom_y: sample.input_bottom_y,
                keyboard_top_y: sample.keyboard_top_y,
                gap_pt: signed_gap,
                kind,
            });
        }
    }

    if visible_frame_count == 0 {
        return MetricState::unavailable(
            "no visible keyboard frames were recorded for keyboard detach validation",
        );
    }

    MetricState::measured(KeyboardDetachReport {
        visible_frame_count,
        max_abs_gap_pt,
        violations,
    })
}
