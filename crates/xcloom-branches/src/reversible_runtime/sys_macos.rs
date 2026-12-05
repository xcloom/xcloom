use super::XCLOOM_BRANCH_RUNTIME_C;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let target = fs::read_link(src)?;
    std::os::unix::fs::symlink(&target, dst)?;
    Ok(())
}

pub(super) fn compile_branch_runtime_dylib_for_platform(
    output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    let norm = platform.trim().to_ascii_lowercase();
    let (sdk_name, target_triple, expected_platform_id): (Option<&str>, Option<String>, u32) =
        match norm.as_str() {
            "macos" => (None, None, 1),
            "ios-simulator" | "iphonesimulator" => {
                let arch = if cfg!(target_arch = "x86_64") {
                    "x86_64"
                } else {
                    "arm64"
                };
                (
                    Some("iphonesimulator"),
                    Some(format!("{arch}-apple-ios17.0-simulator")),
                    7,
                )
            }
            "ios" | "iphoneos" => (Some("iphoneos"), Some("arm64-apple-ios17.0".to_string()), 2),
            other => {
                bail!(
                    "unsupported branch runtime platform '{other}'; expected 'macos', 'ios-simulator', or 'ios'"
                );
            }
        };

    let tmp = tempfile::tempdir().context("creating temporary build directory for runtime C")?;
    let src_path = tmp.path().join("xcloom_branch_runtime.c");
    fs::write(&src_path, XCLOOM_BRANCH_RUNTIME_C)
        .with_context(|| format!("writing {}", src_path.display()))?;

    if let Some(parent) = output_dylib.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent dir {}", parent.display()))?;
    }

    let install_name = output_dylib
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!("@rpath/{n}"))
        .unwrap_or_else(|| "@rpath/libXCLoomBranchRuntime.dylib".to_string());

    let mut cmd = if let Some(sdk) = sdk_name {
        let sdk_path = resolve_sdk_path(sdk)?;
        let mut c = Command::new("/usr/bin/xcrun");
        c.args(["--sdk", sdk, "clang"]);
        if let Some(ref triple) = target_triple {
            c.args(["-target", triple]);
        }
        c.arg("-isysroot").arg(sdk_path);
        c
    } else {
        let clang = resolve_clang_binary()?;
        Command::new(clang)
    };

    cmd.args([
        "-dynamiclib",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-install_name",
        &install_name,
        "-framework",
        "CoreFoundation",
        "-framework",
        "Foundation",
        "-lobjc",
    ])
    .arg(&src_path)
    .arg("-o")
    .arg(output_dylib);

    let out = cmd.output().with_context(|| {
        format!(
            "invoking clang to build branch runtime dylib ({norm}) -> {}",
            output_dylib.display()
        )
    })?;
    if !out.status.success() {
        bail!(
            "clang failed building {} ({norm}):\n{}",
            output_dylib.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if !output_dylib.is_file() {
        bail!(
            "clang succeeded but output dylib missing at {}",
            output_dylib.display()
        );
    }

    let sign_out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(output_dylib)
        .output()
        .context("ad-hoc signing compiled branch runtime dylib")?;
    if !sign_out.status.success() {
        bail!(
            "codesign --force --sign - failed on {}: {}",
            output_dylib.display(),
            String::from_utf8_lossy(&sign_out.stderr).trim()
        );
    }

    verify_macho_platform_id(output_dylib, expected_platform_id)?;
    Ok(output_dylib.to_path_buf())
}

fn resolve_sdk_path(sdk: &str) -> Result<PathBuf> {
    let out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", sdk, "--show-sdk-path"])
        .output()
        .with_context(|| format!("running xcrun --sdk {sdk} --show-sdk-path"))?;
    if !out.status.success() {
        bail!(
            "xcrun --sdk {sdk} --show-sdk-path failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let sdk_path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !sdk_path.is_dir() {
        bail!("{sdk} SDK path does not exist: {}", sdk_path.display());
    }
    Ok(sdk_path)
}

fn resolve_clang_binary() -> Result<PathBuf> {
    let direct = Path::new("/usr/bin/clang");
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    let out = Command::new("/usr/bin/xcrun")
        .args(["--find", "clang"])
        .output()
        .context("running xcrun --find clang")?;
    if !out.status.success() {
        bail!(
            "clang not found via /usr/bin/clang or xcrun: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let found = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !found.is_file() {
        bail!(
            "xcrun returned non-existent clang path: {}",
            found.display()
        );
    }
    Ok(found)
}

fn verify_macho_platform_id(dylib_path: &Path, expected_platform_id: u32) -> Result<()> {
    let otool = Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(dylib_path)
        .output()
        .with_context(|| format!("running otool -l on {}", dylib_path.display()))?;
    if !otool.status.success() {
        bail!(
            "otool -l failed on {}: {}",
            dylib_path.display(),
            String::from_utf8_lossy(&otool.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&otool.stdout);
    let actual = parse_otool_lc_build_version_platform_id(&stdout).with_context(|| {
        format!(
            "missing LC_BUILD_VERSION platform in {}",
            dylib_path.display()
        )
    })?;
    if actual != expected_platform_id {
        bail!(
            "Mach-O LC_BUILD_VERSION platform mismatch on {}: expected {expected_platform_id}, got {actual}",
            dylib_path.display()
        );
    }
    Ok(())
}

fn parse_otool_lc_build_version_platform_id(otool_stdout: &str) -> Result<u32> {
    let mut in_build_ver = false;
    for raw_line in otool_stdout.lines() {
        let line = raw_line.trim();
        if line.starts_with("Load command ") {
            in_build_ver = false;
            continue;
        }
        if let Some(cmd_val) = line.strip_prefix("cmd ") {
            in_build_ver = cmd_val.trim() == "LC_BUILD_VERSION";
            continue;
        }
        if in_build_ver && let Some(val) = line.strip_prefix("platform ") {
            let token = val
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            let id = match token.as_str() {
                "1" | "MACOS" | "PLATFORM_MACOS" => 1,
                "2" | "IOS" | "PLATFORM_IOS" => 2,
                "7" | "IOSSIMULATOR" | "PLATFORM_IOSSIMULATOR" => 7,
                other => other
                    .parse::<u32>()
                    .with_context(|| format!("unrecognized Mach-O platform '{other}'"))?,
            };
            return Ok(id);
        }
    }
    bail!("LC_BUILD_VERSION load command not found in otool -l output")
}
