//! Unified macOS `xcrun --sdk iphonesimulator clang` builder for C11 and Objective-C dylibs.

use super::super::macho_verify::verify_ios_simulator_dylib_file;
use super::super::{CODESIGN_BIN, XCRUN_BIN};
use super::{
    host_simulator_arch, validate_framework_name, validate_library_name, CompiledSimDylib,
    SimDylibLang,
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);
static CACHED_SIM_SDK_AND_CLANG: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();

struct ScratchDirGuard(PathBuf);

impl ScratchDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir)
            .with_context(|| format!("creating scratch dir {}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            let _rm = fs::remove_dir_all(&self.0);
        }
    }
}

struct StagingFileGuard(Option<PathBuf>);

impl StagingFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && path.exists()
        {
            let _rm = fs::remove_file(&path);
        }
    }
}

fn resolve_iphonesimulator_sdk_and_clang() -> Result<(PathBuf, PathBuf)> {
    if let Some(cached) = CACHED_SIM_SDK_AND_CLANG.get()
        && cached.0.is_dir()
        && cached.1.is_file()
    {
        return Ok(cached.clone());
    }
    let sdk_out = Command::new(XCRUN_BIN)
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
    let sdk_path = PathBuf::from(&sdk_str);
    if sdk_str.is_empty() || !sdk_path.is_dir() {
        bail!("iphonesimulator SDK directory not found at '{sdk_str}'");
    }
    let clang_out = Command::new(XCRUN_BIN)
        .args(["--sdk", "iphonesimulator", "--find", "clang"])
        .output()
        .context("resolving iphonesimulator clang path via xcrun")?;
    let clang_path = if clang_out.status.success() {
        let p = PathBuf::from(String::from_utf8_lossy(&clang_out.stdout).trim());
        if p.is_file() {
            p
        } else {
            PathBuf::from("/usr/bin/clang")
        }
    } else {
        PathBuf::from("/usr/bin/clang")
    };
    let pair = (sdk_path, clang_path);
    let _ = CACHED_SIM_SDK_AND_CLANG.set(pair.clone());
    Ok(pair)
}

fn sim_clang_module_cache_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("sim-clang-modules")
}

pub(super) fn compile_sim_dylib(
    lang: SimDylibLang,
    source: &str,
    out_dylib: &Path,
    extra_frameworks: &[&str],
    extra_libraries: &[&str],
) -> Result<CompiledSimDylib> {
    let lang_label = match lang {
        SimDylibLang::C11 => "C",
        SimDylibLang::ObjcArc => "Objective-C",
    };
    if source.trim().is_empty() {
        bail!("{lang_label} source for iphonesimulator dylib must not be empty");
    }
    let file_name = out_dylib
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("invalid output dylib path {}", out_dylib.display()))?;
    if !file_name.ends_with(".dylib") {
        bail!(
            "output simulator library '{}' must end with .dylib",
            out_dylib.display()
        );
    }

    let mut frameworks = Vec::with_capacity(extra_frameworks.len());
    for &fw in extra_frameworks {
        let valid = validate_framework_name(fw)?;
        if !frameworks.contains(&valid) {
            frameworks.push(valid);
        }
    }
    let mut libraries = Vec::with_capacity(extra_libraries.len());
    for &lib in extra_libraries {
        let valid = validate_library_name(lib)?;
        if !libraries.contains(&valid) {
            libraries.push(valid);
        }
    }

    let (sdk_path, clang_bin) = resolve_iphonesimulator_sdk_and_clang()?;
    let sdk_str = sdk_path.to_string_lossy().into_owned();
    let arch = host_simulator_arch()?;
    let target_triple = format!("{arch}-apple-ios17.0-simulator");

    let parent_dir = match out_dylib.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent_dir)
        .with_context(|| format!("creating parent directory {}", parent_dir.display()))?;

    let scratch = ScratchDirGuard::create("xcloom-sim-dylib")?;
    let src_filename = match lang {
        SimDylibLang::C11 => "sim_probe.c",
        SimDylibLang::ObjcArc => "sim_runtime.m",
    };
    let src_path = scratch.path().join(src_filename);
    fs::write(&src_path, source)
        .with_context(|| format!("writing {lang_label} source {}", src_path.display()))?;

    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dylib = parent_dir.join(format!(
        ".xcloom-staging-{}-{seq}-{file_name}",
        std::process::id()
    ));
    let mut staging_guard = StagingFileGuard::new(staging_dylib.clone());

    let install_name = format!("@rpath/{file_name}");
    let mut clang_cmd = Command::new(&clang_bin);
    clang_cmd.args(["-dynamiclib"]);
    match lang {
        SimDylibLang::C11 => {
            clang_cmd.args(["-std=c11"]);
        }
        SimDylibLang::ObjcArc => {
            let pcm_dir = sim_clang_module_cache_dir();
            let _ = fs::create_dir_all(&pcm_dir);
            clang_cmd.args([
                "-x",
                "objective-c",
                "-fobjc-arc",
                "-fmodules",
                &format!("-fmodules-cache-path={}", pcm_dir.display()),
                "-Werror",
            ]);
        }
    }
    clang_cmd.args([
        "-target",
        &target_triple,
        "-isysroot",
        &sdk_str,
        "-O2",
        "-Wall",
        "-Wextra",
        "-fno-omit-frame-pointer",
        "-install_name",
        &install_name,
    ]);
    for fw in &frameworks {
        clang_cmd.args(["-framework", fw]);
    }
    for lib in &libraries {
        clang_cmd.arg(format!("-l{lib}"));
    }
    clang_cmd.arg("-o").arg(&staging_dylib).arg(&src_path);

    let compile_out = clang_cmd
        .output()
        .with_context(|| format!("invoking xcrun --sdk iphonesimulator clang ({lang_label})"))?;
    if !compile_out.status.success() {
        bail!(
            "iphonesimulator {lang_label} clang failed ({}): {}",
            compile_out.status,
            String::from_utf8_lossy(&compile_out.stderr).trim()
        );
    }

    let sign_out = Command::new(CODESIGN_BIN)
        .args(["--force", "--sign", "-"])
        .arg(&staging_dylib)
        .output()
        .context("ad-hoc signing compiled iphonesimulator dylib")?;
    if !sign_out.status.success() {
        bail!(
            "codesign --force --sign - failed on {}: {}",
            staging_dylib.display(),
            String::from_utf8_lossy(&sign_out.stderr).trim()
        );
    }

    let build_ver = verify_ios_simulator_dylib_file(&staging_dylib).with_context(|| {
        format!(
            "Mach-O platform verification failed for {}",
            out_dylib.display()
        )
    })?;

    fs::rename(&staging_dylib, out_dylib).with_context(|| {
        format!(
            "moving verified dylib {} to {}",
            staging_dylib.display(),
            out_dylib.display()
        )
    })?;
    staging_guard.disarm();

    Ok(CompiledSimDylib {
        path: out_dylib.to_path_buf(),
        arch: arch.to_string(),
        target_triple,
        sdk_path,
        platform: build_ver.platform,
        minos: build_ver.minos,
        sdk_version: build_ver.sdk,
        adhoc_signed: true,
    })
}

pub(super) fn ensure_cached_objc_dylib(
    cache_dir: &Path,
    stem: &str,
    objc_source: &str,
    extra_frameworks: &[&str],
) -> Result<CompiledSimDylib> {
    let clean_stem: String = stem
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if clean_stem.is_empty() {
        bail!("dylib cache stem must not be empty");
    }
    let (sdk_path, _) = resolve_iphonesimulator_sdk_and_clang()?;
    let arch = host_simulator_arch()?;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-sim-objc-dylib-v1\0");
    hasher.update(arch.as_bytes());
    hasher.update(b"\0");
    hasher.update(sdk_path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    for fw in extra_frameworks {
        hasher.update(fw.as_bytes());
        hasher.update(b",");
    }
    hasher.update(b"\0");
    hasher.update(objc_source.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let out_path = cache_dir.join(format!("lib{clean_stem}-{arch}-{}.dylib", &digest[..16]));
    if out_path.is_file()
        && let Ok(build_ver) = verify_ios_simulator_dylib_file(&out_path)
    {
        return Ok(CompiledSimDylib {
            path: out_path,
            arch: arch.to_string(),
            target_triple: format!("{arch}-apple-ios17.0-simulator"),
            sdk_path,
            platform: build_ver.platform,
            minos: build_ver.minos,
            sdk_version: build_ver.sdk,
            adhoc_signed: true,
        });
    }
    compile_sim_dylib(
        SimDylibLang::ObjcArc,
        objc_source,
        &out_path,
        extra_frameworks,
        &[],
    )
}
