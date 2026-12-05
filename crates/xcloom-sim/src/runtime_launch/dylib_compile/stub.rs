//! Non-macOS stubs for `iphonesimulator` dylib compilation.

use super::{validate_framework_name, validate_library_name, CompiledSimDylib, SimDylibLang};
use anyhow::{bail, Result};
use std::path::Path;

pub(super) fn compile_sim_dylib(
    lang: SimDylibLang,
    _source: &str,
    _out_dylib: &Path,
    extra_frameworks: &[&str],
    extra_libraries: &[&str],
) -> Result<CompiledSimDylib> {
    for &fw in extra_frameworks {
        validate_framework_name(fw)?;
    }
    for &lib in extra_libraries {
        validate_library_name(lib)?;
    }
    match lang {
        SimDylibLang::C11 => {
            bail!("ios-simulator dylib compilation requires macOS with Xcode iphonesimulator SDK")
        }
        SimDylibLang::ObjcArc => bail!(
            "ios-simulator Objective-C dylib compilation requires macOS with Xcode iphonesimulator SDK"
        ),
    }
}

pub(super) fn ensure_cached_objc_dylib(
    _cache_dir: &Path,
    _stem: &str,
    _objc_source: &str,
    extra_frameworks: &[&str],
) -> Result<CompiledSimDylib> {
    for &fw in extra_frameworks {
        validate_framework_name(fw)?;
    }
    bail!(
        "ios-simulator Objective-C dylib compilation requires macOS with Xcode iphonesimulator SDK"
    )
}
