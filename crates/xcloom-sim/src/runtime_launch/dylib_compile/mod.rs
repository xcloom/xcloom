//! Compilation and ad-hoc signing of `iphonesimulator` C and Objective-C dylibs.

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
#[cfg(not(target_os = "macos"))]
#[path = "stub.rs"]
mod imp;

use super::macho_verify::MachOBuildPlatform;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Metadata for a compiled, ad-hoc signed, `otool`-verified `iphonesimulator` `.dylib`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSimDylib {
    pub path: PathBuf,
    pub arch: String,
    pub target_triple: String,
    pub sdk_path: PathBuf,
    pub platform: MachOBuildPlatform,
    pub minos: Option<String>,
    pub sdk_version: Option<String>,
    pub adhoc_signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SimDylibLang {
    C11,
    ObjcArc,
}

/// Host simulator architecture (`arm64` on Apple Silicon, `x86_64` on Intel).
pub fn host_simulator_arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "aarch64" => Ok("arm64"),
        "x86_64" => Ok("x86_64"),
        other => bail!("unsupported host architecture for iOS Simulator: {other}"),
    }
}

pub(crate) fn validate_framework_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("framework name must not be empty");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || trimmed == "."
        || trimmed == ".."
    {
        bail!("invalid Apple framework name '{trimmed}'");
    }
    Ok(trimmed)
}

/// Validate a `-l<name>` library name (`objc`, `c++`, `z`, `sqlite3`).
pub(crate) fn validate_library_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("library name must not be empty");
    }
    if trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
        || trimmed == "."
        || trimmed == ".."
    {
        bail!("invalid system library name '{trimmed}'");
    }
    Ok(trimmed)
}

/// Compile a C11 source string into an ad-hoc signed `iphonesimulator` `.dylib`, verifying via
/// `otool -l` that the output is `LC_BUILD_VERSION` `platform 7` (`IOSSIMULATOR`).
pub fn compile_ios_simulator_dylib(
    c_source: &str,
    out_dylib: &Path,
    extra_frameworks: &[&str],
) -> Result<CompiledSimDylib> {
    imp::compile_sim_dylib(
        SimDylibLang::C11,
        c_source,
        out_dylib,
        extra_frameworks,
        &[],
    )
}

/// Like [`compile_ios_simulator_dylib`], additionally linking `-l<name>` system libraries (for
/// example `objc` for sources that call the Objective-C runtime from C).
pub fn compile_ios_simulator_dylib_with_libraries(
    c_source: &str,
    out_dylib: &Path,
    extra_frameworks: &[&str],
    extra_libraries: &[&str],
) -> Result<CompiledSimDylib> {
    imp::compile_sim_dylib(
        SimDylibLang::C11,
        c_source,
        out_dylib,
        extra_frameworks,
        extra_libraries,
    )
}

/// Compile an Objective-C (`.m`, ARC) source string into an ad-hoc signed `iphonesimulator`
/// `.dylib`, verifying via `otool -l`, `lipo -archs`, and `codesign --verify --strict` that the
/// output is a valid host-arch `LC_BUILD_VERSION` `platform 7` (`IOSSIMULATOR`) binary.
pub fn compile_ios_simulator_objc_dylib(
    objc_source: &str,
    out_dylib: &Path,
    extra_frameworks: &[&str],
) -> Result<CompiledSimDylib> {
    imp::compile_sim_dylib(
        SimDylibLang::ObjcArc,
        objc_source,
        out_dylib,
        extra_frameworks,
        &[],
    )
}

/// Compile or reuse a content-addressed cached `iphonesimulator` Objective-C `.dylib` in `cache_dir`.
pub fn ensure_cached_ios_simulator_objc_dylib(
    cache_dir: &Path,
    stem: &str,
    objc_source: &str,
    extra_frameworks: &[&str],
) -> Result<CompiledSimDylib> {
    imp::ensure_cached_objc_dylib(cache_dir, stem, objc_source, extra_frameworks)
}
