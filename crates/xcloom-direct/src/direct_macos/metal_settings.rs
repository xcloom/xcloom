//! MetalCompiler.xcspec settings: the arguments `metal` gets for a target's `MTL_*` settings,
//! and the header files those arguments make a compile read (for the Metal cache key and the
//! build receipt). Preflight, the compile and the receipt call the same functions.
//!
//! Recorded from MetalCompiler.xcspec (Xcode 27.2, 27B52):
//! - `MTL_HEADER_SEARCH_PATHS` → `-I<dir>`; `MTL_PREPROCESSOR_DEFINITIONS` → `-D<def>`.
//! - `MTL_LANGUAGE_REVISION` → `-std=<ios|macos>-metalX.Y` (`metalX.Y` from Metal 3.0);
//!   `UseDeploymentTarget` passes nothing.
//! - `MTL_MATH_MODE` (default `$(MTL_MATH_MODE_derived_$(MTL_FAST_MATH):default=FAST)`, so
//!   `SAFE` when `MTL_FAST_MATH = NO`) → `-fmetal-math-mode=fast|relaxed|safe`.
//! - `MTL_MATH_FP32_FUNCTIONS` (default `PRECISE` when `MTL_FAST_MATH = NO`, else `FAST`) →
//!   `-fmetal-math-fp32-functions=fast|precise`.
//! - `MTL_ENABLE_MODULES` `YES` → `-fmodules=all`, `NO` → `-fmodules=none`, `STDLIB` nothing.
//! - `MTL_ENABLE_DEBUG_INFO` `YES` → `-gline-tables-only`, `INCLUDE_SOURCE` → also
//!   `-frecord-sources`.
//! - `MTL_OPTIMIZATION_LEVEL = s` → `-Os`; `MTL_COMPILER_FLAGS` verbatim.
//!
//! `UseLanguageDefault` passes nothing for the two math settings.

use crate::pbxproj_build::setting_values::{self, has_unresolved};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

type Issue = (String, String);

/// `MTL_HEADER_SEARCH_PATHS`, absolute. `Err` for an unresolved entry, the recursive `/**`, and
/// a directory outside `source_root` (also through a symlink): the engine reads and hashes the
/// headers there, so it keeps to the project.
pub(crate) fn header_search_dirs(
    settings: &BTreeMap<String, String>,
    source_root: &Path,
) -> Result<Vec<PathBuf>, Issue> {
    let mut out = Vec::new();
    for dir in setting_values::list(settings, "MTL_HEADER_SEARCH_PATHS") {
        if dir.trim_end_matches('/').ends_with("**") || has_unresolved(&dir) {
            return Err(("MTL_HEADER_SEARCH_PATHS".into(), dir));
        }
        let p = Path::new(dir.trim_end_matches('/'));
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            source_root.join(p)
        };
        if crate::pbxproj_build::ensure_path_confined_to_source_root(
            &abs,
            source_root,
            "MTL_HEADER_SEARCH_PATHS",
        )
        .is_err()
        {
            return Err(("MTL_HEADER_SEARCH_PATHS".into(), dir));
        }
        out.push(abs);
    }
    Ok(out)
}

fn enum_value(
    settings: &BTreeMap<String, String>,
    key: &str,
    allowed: &[&str],
) -> Result<Option<String>, Issue> {
    match setting_values::scalar(settings, key) {
        None => Ok(None),
        Some(v) if allowed.contains(&v.as_str()) => Ok(Some(v)),
        Some(v) => Err((key.to_string(), v)),
    }
}

/// The `metal` arguments of the settings (see the module docs). `Err((setting, value))` for a
/// value the spec does not list or that does not resolve.
pub(crate) fn setting_args(
    settings: &BTreeMap<String, String>,
    platform: ApplePlatform,
    source_root: &Path,
) -> Result<Vec<String>, Issue> {
    let mut out = Vec::new();
    for dir in header_search_dirs(settings, source_root)? {
        out.push("-I".into());
        out.push(dir.display().to_string());
    }
    for d in setting_values::list(settings, "MTL_PREPROCESSOR_DEFINITIONS") {
        if has_unresolved(&d) {
            return Err(("MTL_PREPROCESSOR_DEFINITIONS".into(), d));
        }
        out.push(format!("-D{d}"));
    }
    if let Some(rev) = setting_values::scalar(settings, "MTL_LANGUAGE_REVISION") {
        let dialect = if platform == ApplePlatform::MacOs {
            "macos"
        } else {
            "ios"
        };
        let std = match rev.as_str() {
            "UseDeploymentTarget" => None,
            "iOSMetal10" => Some(format!("{dialect}-metal1.0")),
            "Metal11" | "Metal12" | "Metal20" | "Metal21" | "Metal22" | "Metal23" | "Metal24" => {
                let digits = &rev[5..];
                Some(format!("{dialect}-metal{}.{}", &digits[..1], &digits[1..]))
            }
            "Metal30" | "Metal31" | "Metal32" | "Metal40" | "Metal41" => {
                let digits = &rev[5..];
                Some(format!("metal{}.{}", &digits[..1], &digits[1..]))
            }
            _ => return Err(("MTL_LANGUAGE_REVISION".into(), rev)),
        };
        out.extend(std.map(|s| format!("-std={s}")));
    }
    let fast_math = setting_values::boolean(settings, "MTL_FAST_MATH")
        .map_err(|v| ("MTL_FAST_MATH".to_string(), v))?
        .unwrap_or(true);
    let math = enum_value(
        settings,
        "MTL_MATH_MODE",
        &["UseLanguageDefault", "RELAXED", "FAST", "SAFE"],
    )?
    .unwrap_or_else(|| if fast_math { "FAST" } else { "SAFE" }.into());
    if math != "UseLanguageDefault" {
        out.push(format!("-fmetal-math-mode={}", math.to_ascii_lowercase()));
    }
    let fp32 = enum_value(
        settings,
        "MTL_MATH_FP32_FUNCTIONS",
        &["UseLanguageDefault", "FAST", "PRECISE"],
    )?
    .unwrap_or_else(|| if fast_math { "FAST" } else { "PRECISE" }.into());
    if fp32 != "UseLanguageDefault" {
        out.push(format!(
            "-fmetal-math-fp32-functions={}",
            fp32.to_ascii_lowercase()
        ));
    }
    match enum_value(settings, "MTL_ENABLE_MODULES", &["YES", "STDLIB", "NO"])?.as_deref() {
        Some("YES") => out.push("-fmodules=all".into()),
        Some("NO") => out.push("-fmodules=none".into()),
        _ => {}
    }
    match enum_value(
        settings,
        "MTL_ENABLE_DEBUG_INFO",
        &["YES", "INCLUDE_SOURCE", "NO"],
    )?
    .as_deref()
    {
        Some("YES") => out.push("-gline-tables-only".into()),
        Some("INCLUDE_SOURCE") => {
            out.extend(["-gline-tables-only".into(), "-frecord-sources".into()]);
        }
        _ => {}
    }
    if enum_value(settings, "MTL_OPTIMIZATION_LEVEL", &["default", "s"])?.as_deref() == Some("s") {
        out.push("-Os".into());
    }
    for f in setting_values::list(settings, "MTL_COMPILER_FLAGS") {
        if has_unresolved(&f) {
            return Err(("MTL_COMPILER_FLAGS".into(), f));
        }
        out.push(f);
    }
    Ok(out)
}

/// Whether the library records source paths (debug info): its bytes then depend on where the
/// project is, so the cache key must too.
pub(crate) fn records_source_paths(args: &[String]) -> bool {
    args.iter().any(|a| a == "-gline-tables-only")
}

const HEADER_EXTENSIONS: &[&str] = &["h", "hh", "hpp", "hxx", "inc", "ipp", "def", "metal"];
const SKIPPED_DIRS: &[&str] = &[
    "Pods",
    "DerivedData",
    "SourcePackages",
    "node_modules",
    "build",
    "Build",
];

fn collect_headers(dir: &Path, canon_root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            // Only a link to a file inside the project counts; linked directories are not walked.
            let inside =
                fs::canonicalize(&p).is_ok_and(|c| c.starts_with(canon_root) && c.is_file());
            if !inside {
                continue;
            }
        }
        if ft.is_dir() {
            if !SKIPPED_DIRS.contains(&name) && !name.ends_with(".xcodeproj") {
                collect_headers(&p, canon_root, depth + 1, out);
            }
        } else if p
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| HEADER_EXTENSIONS.iter().any(|h| x.eq_ignore_ascii_case(h)))
        {
            out.push(p);
        }
    }
}

/// Files a Metal compile of `metal_files` can `#include`: header-like files (and other `.metal`
/// files) under each source's directory and each `MTL_HEADER_SEARCH_PATHS` directory, sorted,
/// each once, without the sources themselves. Nothing is read without Metal sources, outside
/// `source_root`, or through a symlink that leaves it; search paths that do not resolve or leave
/// the project contribute nothing (preflight and the compile reject them).
pub(crate) fn header_inputs(
    settings: &BTreeMap<String, String>,
    metal_files: &[PathBuf],
    source_root: &Path,
) -> Vec<PathBuf> {
    if metal_files.is_empty() {
        return Vec::new();
    }
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let mut dirs: Vec<PathBuf> = metal_files
        .iter()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .filter(|d| fs::canonicalize(d).is_ok_and(|c| c.starts_with(&canon_root)))
        .collect();
    dirs.extend(header_search_dirs(settings, source_root).unwrap_or_default());
    dirs.sort();
    dirs.dedup();
    let mut out = Vec::new();
    for d in &dirs {
        collect_headers(d, &canon_root, 0, &mut out);
    }
    out.sort();
    out.dedup();
    out.retain(|p| !metal_files.contains(p));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn settings_follow_metal_compiler_xcspec() {
        let root = Path::new("/P");
        let args = setting_args(
            &m(&[
                (
                    "MTL_HEADER_SEARCH_PATHS",
                    "$(inherited) Shaders/Include /P/abs/inc ${inherited}",
                ),
                ("MTL_PREPROCESSOR_DEFINITIONS", "A=1 $(B_DEF)"),
                ("B_DEF", "B"),
                ("MTL_LANGUAGE_REVISION", "Metal22"),
                ("MTL_FAST_MATH", "NO"),
                ("MTL_ENABLE_DEBUG_INFO", "INCLUDE_SOURCE"),
                ("MTL_OPTIMIZATION_LEVEL", "s"),
                ("MTL_COMPILER_FLAGS", "-Wno-unused-variable"),
            ]),
            ApplePlatform::IosSimulator,
            root,
        )
        .unwrap();
        assert_eq!(
            args,
            [
                "-I",
                "/P/Shaders/Include",
                "-I",
                "/P/abs/inc",
                "-DA=1",
                "-DB",
                "-std=ios-metal2.2",
                "-fmetal-math-mode=safe",
                "-fmetal-math-fp32-functions=precise",
                "-gline-tables-only",
                "-frecord-sources",
                "-Os",
                "-Wno-unused-variable"
            ]
        );
        assert!(records_source_paths(&args));
        let only = |pairs: &[(&str, &str)], p| setting_args(&m(pairs), p, root);
        // The defaults Xcode passes for every Metal compile.
        assert_eq!(
            only(&[], ApplePlatform::Ios).unwrap(),
            ["-fmetal-math-mode=fast", "-fmetal-math-fp32-functions=fast"]
        );
        let rev = |r: &str, p| only(&[("MTL_LANGUAGE_REVISION", r)], p).unwrap()[0].clone();
        assert_eq!(rev("Metal12", ApplePlatform::MacOs), "-std=macos-metal1.2");
        assert_eq!(rev("Metal31", ApplePlatform::MacOs), "-std=metal3.1");
        assert_eq!(rev("iOSMetal10", ApplePlatform::Ios), "-std=ios-metal1.0");
        // MTL_MATH_MODE / MTL_MATH_FP32_FUNCTIONS win over MTL_FAST_MATH.
        assert_eq!(
            only(
                &[
                    ("MTL_FAST_MATH", "NO"),
                    ("MTL_MATH_MODE", "RELAXED"),
                    ("MTL_MATH_FP32_FUNCTIONS", "UseLanguageDefault"),
                    ("MTL_ENABLE_MODULES", "NO"),
                ],
                ApplePlatform::Ios
            )
            .unwrap(),
            ["-fmetal-math-mode=relaxed", "-fmodules=none"]
        );
        for (k, v) in [
            ("MTL_LANGUAGE_REVISION", "Metal99"),
            ("MTL_HEADER_SEARCH_PATHS", "Shaders/**"),
            ("MTL_HEADER_SEARCH_PATHS", "${SHADER_ROOT}/inc"),
            ("MTL_FAST_MATH", "$(FAST)"),
            ("MTL_MATH_MODE", "fast"),
            ("MTL_ENABLE_DEBUG_INFO", "FULL"),
            ("MTL_COMPILER_FLAGS", "-I$(GEN)"),
        ] {
            assert!(only(&[(k, v)], ApplePlatform::Ios).is_err(), "{k} = {v}");
        }
    }

    #[test]
    fn header_inputs_cover_source_dirs_and_search_paths() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        for f in [
            "Shaders/Kernel.metal",
            "Shaders/Types.h",
            "Shaders/Sub/Deep.h",
            "Shaders/notes.txt",
            "Include/Config.h",
            "Include/build/Ignored.h",
            "Other/Unrelated.h",
        ] {
            fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
            fs::write(root.join(f), "x").unwrap();
        }
        let got = header_inputs(
            &m(&[("MTL_HEADER_SEARCH_PATHS", "Include")]),
            &[root.join("Shaders/Kernel.metal")],
            root,
        );
        assert_eq!(
            got,
            [
                root.join("Include/Config.h"),
                root.join("Shaders/Sub/Deep.h"),
                root.join("Shaders/Types.h"),
            ]
        );
    }

    #[test]
    fn nothing_outside_the_project_is_read() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("P");
        let outside = td.path().join("Outside");
        fs::create_dir_all(root.join("Shaders")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("Shaders/K.metal"), "x").unwrap();
        fs::write(root.join("Shaders/In.h"), "x").unwrap();
        fs::write(outside.join("Secret.h"), "x").unwrap();
        std::os::unix::fs::symlink(outside.join("Secret.h"), root.join("Shaders/Link.h")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("Shaders/LinkDir")).unwrap();
        let metal = [root.join("Shaders/K.metal")];

        // No Metal sources: nothing is walked, whatever the settings say.
        assert!(header_inputs(&m(&[("MTL_HEADER_SEARCH_PATHS", "/etc")]), &[], &root).is_empty());
        // Links out of the project are skipped.
        assert_eq!(
            header_inputs(&m(&[]), &metal, &root),
            [root.join("Shaders/In.h")]
        );
        // Search paths outside the project fall back and are not read.
        for dir in ["/etc", "../Outside", "Shaders/LinkDir"] {
            let s = m(&[("MTL_HEADER_SEARCH_PATHS", dir)]);
            assert!(
                setting_args(&s, ApplePlatform::Ios, &root).is_err(),
                "{dir}"
            );
            assert_eq!(
                header_inputs(&s, &metal, &root),
                [root.join("Shaders/In.h")],
                "{dir}"
            );
        }
    }
}
