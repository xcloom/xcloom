//! Platform validation, clang compilation, ad-hoc signing, and TCC symbol auditing for the virtual peripherals dylib.

use super::runtime_sources::{
    virtual_peripherals_ios_simulator_objc_source, XCLOOM_VIRTUAL_PERIPHERALS_C,
    XCLOOM_VIRTUAL_PERIPHERALS_H,
};
use super::FORBIDDEN_TCC_MEDIA_SYMBOLS;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Paths produced by compiling [`XCLOOM_VIRTUAL_PERIPHERALS_C`].
#[derive(Debug, Clone)]
pub struct CompiledVirtualPeripherals {
    pub dylib_path: PathBuf,
    pub header_path: PathBuf,
    pub source_path: PathBuf,
}

/// Validate the requested target platform for `libXCLoomVirtualPeripherals.dylib`.
///
/// Supports macOS (`macos`) and iOS Simulator (`ios-simulator`). Requesting `ios`, `ios-device`,
/// or any other target returns `XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED`.
pub fn validate_virtual_peripherals_platform(platform: &str) -> Result<&'static str> {
    match platform.trim().to_ascii_lowercase().as_str() {
        "macos" => Ok("macos"),
        "ios-simulator" => Ok("ios-simulator"),
        "ios" | "ios-device" => bail!(
            "XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: libXCLoomVirtualPeripherals.dylib supports `--platform macos` and `--platform ios-simulator` only; '{platform}' is not supported"
        ),
        other => bail!(
            "XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'; libXCLoomVirtualPeripherals.dylib supports `macos` and `ios-simulator` only"
        ),
    }
}

/// Compile `libXCLoomVirtualPeripherals.dylib` for the requested platform (`macos` or `ios-simulator`).
///
/// Fails immediately with `XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED` for any unsupported platform.
pub fn compile_virtual_peripherals_dylib_for_platform(
    output_dir: &Path,
    platform: &str,
) -> Result<CompiledVirtualPeripherals> {
    match validate_virtual_peripherals_platform(platform)? {
        "macos" => compile_virtual_peripherals_dylib(output_dir),
        "ios-simulator" => compile_virtual_peripherals_dylib_ios_simulator(output_dir),
        other => {
            bail!("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'")
        }
    }
}

/// Compile `libXCLoomVirtualPeripherals.dylib` for `iphonesimulator` (`LC_BUILD_VERSION platform 7`),
/// ad-hoc sign it, and verify Mach-O platform via `otool -l`.
fn compile_virtual_peripherals_dylib_ios_simulator(
    output_dir: &Path,
) -> Result<CompiledVirtualPeripherals> {
    if !cfg!(target_os = "macos") {
        bail!(
            "compiling iphonesimulator libXCLoomVirtualPeripherals.dylib requires macOS with Xcode"
        );
    }
    fs::create_dir_all(output_dir)
        .with_context(|| format!("creating dylib output dir {}", output_dir.display()))?;

    let header_path = output_dir.join("xcloom_virtual_peripherals.h");
    let source_path = output_dir.join("xcloom_virtual_peripherals.m");
    fs::write(&header_path, XCLOOM_VIRTUAL_PERIPHERALS_H)
        .with_context(|| format!("writing {}", header_path.display()))?;
    fs::write(
        &source_path,
        virtual_peripherals_ios_simulator_objc_source(),
    )
    .with_context(|| format!("writing {}", source_path.display()))?;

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

    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => bail!("unsupported host architecture for iOS Simulator: {other}"),
    };
    let target_triple = format!("{arch}-apple-ios17.0-simulator");
    let dylib_path = output_dir.join("libXCLoomVirtualPeripherals.dylib");

    let out = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-x",
            "objective-c",
            "-fobjc-arc",
            "-target",
            &target_triple,
            "-isysroot",
            &sdk_str,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fno-omit-frame-pointer",
            "-framework",
            "Foundation",
            "-install_name",
            "@rpath/libXCLoomVirtualPeripherals.dylib",
            "-o",
        ])
        .arg(&dylib_path)
        .arg(&source_path)
        .output()
        .context(
            "invoking xcrun --sdk iphonesimulator clang for libXCLoomVirtualPeripherals.dylib",
        )?;
    if !out.status.success() {
        bail!(
            "iphonesimulator clang failed compiling libXCLoomVirtualPeripherals.dylib (status={}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let sign_out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&dylib_path)
        .output()
        .context("ad-hoc signing iphonesimulator libXCLoomVirtualPeripherals.dylib")?;
    if !sign_out.status.success() {
        bail!(
            "codesign --force --sign - failed on {}: {}",
            dylib_path.display(),
            String::from_utf8_lossy(&sign_out.stderr).trim()
        );
    }

    let otool_out = Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(&dylib_path)
        .output()
        .context("verifying iphonesimulator Mach-O platform with otool -l")?;
    if !otool_out.status.success() {
        bail!(
            "otool -l failed on {}: {}",
            dylib_path.display(),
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
        bail!(
            "compiled libXCLoomVirtualPeripherals.dylib did not contain LC_BUILD_VERSION platform 7 (IOSSIMULATOR)"
        );
    }

    Ok(CompiledVirtualPeripherals {
        dylib_path,
        header_path,
        source_path,
    })
}

/// Compile `libXCLoomVirtualPeripherals.dylib` (macOS) or `.so` (other Unix) with
/// `clang -std=c11 -Wall -Wextra -Werror`.
pub fn compile_virtual_peripherals_dylib(output_dir: &Path) -> Result<CompiledVirtualPeripherals> {
    fs::create_dir_all(output_dir)
        .with_context(|| format!("creating dylib output dir {}", output_dir.display()))?;

    let header_path = output_dir.join("xcloom_virtual_peripherals.h");
    let source_path = output_dir.join("xcloom_virtual_peripherals.c");
    fs::write(&header_path, XCLOOM_VIRTUAL_PERIPHERALS_H)
        .with_context(|| format!("writing {}", header_path.display()))?;
    fs::write(&source_path, XCLOOM_VIRTUAL_PERIPHERALS_C)
        .with_context(|| format!("writing {}", source_path.display()))?;

    let dylib_name = if cfg!(target_os = "macos") {
        "libXCLoomVirtualPeripherals.dylib"
    } else {
        "libXCLoomVirtualPeripherals.so"
    };
    let dylib_path = output_dir.join(dylib_name);

    let mut cmd = Command::new("clang");
    cmd.args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC"]);
    if cfg!(target_os = "macos") {
        cmd.args([
            "-dynamiclib",
            "-install_name",
            "@rpath/libXCLoomVirtualPeripherals.dylib",
        ]);
    } else {
        cmd.arg("-shared");
    }
    cmd.arg("-o").arg(&dylib_path).arg(&source_path);
    if !cfg!(target_os = "macos") {
        cmd.arg("-lm");
    }

    let out = cmd
        .output()
        .context("invoking clang to compile libXCLoomVirtualPeripherals")?;
    if !out.status.success() {
        bail!(
            "clang failed compiling libXCLoomVirtualPeripherals (status={}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    Ok(CompiledVirtualPeripherals {
        dylib_path,
        header_path,
        source_path,
    })
}

/// Inspect undefined symbols of a compiled dynamic library via `/usr/bin/nm -u`.
pub fn inspect_undefined_symbols_nm(dylib_path: &Path) -> Result<Vec<String>> {
    let nm_path = if cfg!(target_os = "macos") {
        "/usr/bin/nm"
    } else {
        "nm"
    };
    let out = Command::new(nm_path)
        .arg("-u")
        .arg(dylib_path)
        .output()
        .with_context(|| format!("invoking {nm_path} -u on {}", dylib_path.display()))?;
    if !out.status.success() {
        bail!(
            "{nm_path} -u failed (status={}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let symbols = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    Ok(symbols)
}

/// Assert that an undefined symbol table contains zero references to TCC-guarded
/// macOS/iOS audio, camera, or location frameworks.
pub fn assert_zero_tcc_media_symbols(undefined_symbols: &[String]) -> Result<()> {
    let mut violations = Vec::new();
    for sym in undefined_symbols {
        let lower = sym.to_ascii_lowercase();
        for forbidden in FORBIDDEN_TCC_MEDIA_SYMBOLS {
            if sym.contains(forbidden) || lower.contains(&forbidden.to_ascii_lowercase()) {
                violations.push(format!("{sym} (matched '{forbidden}')"));
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "forbidden TCC-guarded hardware media/location symbols detected in dylib: {}",
            violations.join(", ")
        );
    }
    Ok(())
}
