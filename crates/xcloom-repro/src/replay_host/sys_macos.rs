use super::XCLOOM_REPRO_SHIM_C;
use crate::sqlite_slicer::XCLOOM_SQLITE_TRACE_C;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let target = fs::read_link(src)?;
    std::os::unix::fs::symlink(&target, dst)?;
    Ok(())
}

pub(super) fn append_dyld_insert_env(env: &mut Vec<(String, String)>, dylib: &Path) {
    env.push((
        "DYLD_INSERT_LIBRARIES".to_string(),
        dylib.display().to_string(),
    ));
}

pub(super) fn compile_repro_shim_dylib_for_platform(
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
            other => {
                bail!(
                    "unsupported repro shim platform '{other}'; expected 'macos' or 'ios-simulator'"
                );
            }
        };

    let output_name = output_dylib
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("invalid repro shim output path {}", output_dylib.display())
        })?;
    let parent_dir = match output_dylib.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent_dir)
        .with_context(|| format!("create parent directory {}", parent_dir.display()))?;
    // Build, sign and verify a staging file next to the output, then rename it into place, so a
    // failed compile, codesign or platform check never leaves an unsigned dylib at the final path.
    let staging_seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = StagingFile(Some(parent_dir.join(format!(
        ".{output_name}.xcloom-staging-{}-{staging_seq}",
        std::process::id()
    ))));
    let staging_path = staging.path().to_path_buf();
    let scratch = tempfile::tempdir().context("create scratch dir for repro shim C source")?;
    let c_path = scratch.path().join("xcloom_repro_shim.c");
    fs::write(&c_path, XCLOOM_REPRO_SHIM_C).context("write XCLOOM_REPRO_SHIM_C")?;

    let install_name = output_dylib
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!("@rpath/{n}"))
        .unwrap_or_else(|| "@rpath/libXCLoomReproShim.dylib".to_string());

    let mut cmd = if let Some(sdk) = sdk_name {
        let sdk_out = Command::new("/usr/bin/xcrun")
            .args(["--sdk", sdk, "--show-sdk-path"])
            .output()
            .with_context(|| format!("running xcrun --sdk {sdk} --show-sdk-path"))?;
        if !sdk_out.status.success() {
            bail!(
                "xcrun --sdk {sdk} --show-sdk-path failed: {}",
                String::from_utf8_lossy(&sdk_out.stderr).trim()
            );
        }
        let sdk_path = PathBuf::from(String::from_utf8_lossy(&sdk_out.stdout).trim());
        if !sdk_path.is_dir() {
            bail!("{sdk} SDK path not found: {}", sdk_path.display());
        }
        let mut c = Command::new("/usr/bin/xcrun");
        c.args(["--sdk", sdk, "clang"]);
        if let Some(ref triple) = target_triple {
            c.args(["-target", triple]);
        }
        c.arg("-isysroot").arg(sdk_path);
        c
    } else {
        Command::new("clang")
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
    ])
    .args(super::REPRO_SHIM_APPLE_LINK_ARGS)
    .arg("-o")
    .arg(&staging_path)
    .arg(&c_path);

    let output = cmd
        .output()
        .with_context(|| format!("invoke clang to compile libXCLoomReproShim.dylib ({norm})"))?;
    if !output.status.success() {
        bail!(
            "clang failed compiling libXCLoomReproShim.dylib ({norm}, status={}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let mut sign_cmd = Command::new("/usr/bin/codesign");
    sign_cmd.args(["--force", "--sign", "-"]);
    if let Some(stem) = output_dylib.file_stem().and_then(|s| s.to_str())
        && !stem.is_empty()
    {
        sign_cmd.arg("--identifier").arg(stem);
    }
    let sign_out = sign_cmd
        .arg(&staging_path)
        .output()
        .context("ad-hoc signing compiled repro shim dylib")?;
    if !sign_out.status.success() {
        bail!(
            "codesign --force --sign - failed on {} (output {} left unchanged): {}",
            staging_path.display(),
            output_dylib.display(),
            String::from_utf8_lossy(&sign_out.stderr).trim()
        );
    }

    verify_macho_platform_id(&staging_path, expected_platform_id)?;
    staging.persist(output_dylib)?;
    Ok(output_dylib.to_path_buf())
}

pub(super) fn compile_sqlite_trace_dylib_for_platform(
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
            other => {
                bail!(
                    "unsupported sqlite trace dylib platform '{other}'; expected 'macos' or 'ios-simulator'"
                );
            }
        };

    let output_name = output_dylib
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid sqlite trace output path {}",
                output_dylib.display()
            )
        })?;
    let parent_dir = match output_dylib.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent_dir)
        .with_context(|| format!("create parent directory {}", parent_dir.display()))?;
    let staging_seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = StagingFile(Some(parent_dir.join(format!(
        ".{output_name}.xcloom-staging-{}-{staging_seq}",
        std::process::id()
    ))));
    let staging_path = staging.path().to_path_buf();
    let scratch = tempfile::tempdir().context("create scratch dir for sqlite trace C source")?;
    let c_path = scratch.path().join("xcloom_sqlite_trace.c");
    fs::write(&c_path, XCLOOM_SQLITE_TRACE_C).context("write XCLOOM_SQLITE_TRACE_C")?;

    let install_name = output_dylib
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!("@rpath/{n}"))
        .unwrap_or_else(|| "@rpath/libXCLoomSqliteTrace.dylib".to_string());

    let mut cmd = if let Some(sdk) = sdk_name {
        let sdk_out = Command::new("/usr/bin/xcrun")
            .args(["--sdk", sdk, "--show-sdk-path"])
            .output()
            .with_context(|| format!("running xcrun --sdk {sdk} --show-sdk-path"))?;
        if !sdk_out.status.success() {
            bail!(
                "xcrun --sdk {sdk} --show-sdk-path failed: {}",
                String::from_utf8_lossy(&sdk_out.stderr).trim()
            );
        }
        let sdk_path = PathBuf::from(String::from_utf8_lossy(&sdk_out.stdout).trim());
        if !sdk_path.is_dir() {
            bail!("{sdk} SDK path not found: {}", sdk_path.display());
        }
        let mut c = Command::new("/usr/bin/xcrun");
        c.args(["--sdk", sdk, "clang"]);
        if let Some(ref triple) = target_triple {
            c.args(["-target", triple]);
        }
        c.arg("-isysroot").arg(sdk_path);
        c
    } else {
        Command::new("clang")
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
        "-lsqlite3",
        "-o",
    ])
    .arg(&staging_path)
    .arg(&c_path);

    let output = cmd
        .output()
        .with_context(|| format!("invoke clang to compile libXCLoomSqliteTrace.dylib ({norm})"))?;
    if !output.status.success() {
        bail!(
            "clang failed compiling libXCLoomSqliteTrace.dylib ({norm}, status={}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let mut sign_cmd = Command::new("/usr/bin/codesign");
    sign_cmd.args(["--force", "--sign", "-"]);
    if let Some(stem) = output_dylib.file_stem().and_then(|s| s.to_str())
        && !stem.is_empty()
    {
        sign_cmd.arg("--identifier").arg(stem);
    }
    let sign_out = sign_cmd
        .arg(&staging_path)
        .output()
        .context("ad-hoc signing compiled sqlite trace dylib")?;
    if !sign_out.status.success() {
        bail!(
            "codesign --force --sign - failed on {}: {}",
            staging_path.display(),
            String::from_utf8_lossy(&sign_out.stderr).trim()
        );
    }

    verify_macho_platform_id(&staging_path, expected_platform_id)?;
    staging.persist(output_dylib)?;
    Ok(output_dylib.to_path_buf())
}

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Staging file removed on drop unless it was renamed into place by [`StagingFile::persist`].
struct StagingFile(Option<PathBuf>);

impl StagingFile {
    fn path(&self) -> &Path {
        self.0
            .as_deref()
            .expect("staging path present until persisted")
    }

    fn persist(mut self, dest: &Path) -> Result<()> {
        let src = self.0.take().expect("staging path present until persisted");
        if let Err(err) = fs::rename(&src, dest) {
            let _rm = fs::remove_file(&src);
            return Err(err).with_context(|| {
                format!(
                    "moving signed repro shim {} to {}",
                    src.display(),
                    dest.display()
                )
            });
        }
        Ok(())
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _rm = fs::remove_file(&path);
        }
    }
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
    let mut in_build_ver = false;
    for raw_line in stdout.lines() {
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
            let actual = match token.as_str() {
                "1" | "MACOS" | "PLATFORM_MACOS" => 1,
                "2" | "IOS" | "PLATFORM_IOS" => 2,
                "7" | "IOSSIMULATOR" | "PLATFORM_IOSSIMULATOR" => 7,
                other => other
                    .parse::<u32>()
                    .with_context(|| format!("unrecognized Mach-O platform '{other}'"))?,
            };
            if actual != expected_platform_id {
                bail!(
                        "Mach-O LC_BUILD_VERSION platform mismatch on {}: expected {expected_platform_id}, got {actual}",
                        dylib_path.display()
                    );
            }
            return Ok(());
        }
    }
    bail!(
        "LC_BUILD_VERSION load command missing in {}",
        dylib_path.display()
    )
}
