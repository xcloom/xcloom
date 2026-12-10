//! Ld.xcspec settings outside `OTHER_LDFLAGS` that the engine turns into linker arguments:
//! `LIBRARY_SEARCH_PATHS`, `EXPORTED_SYMBOLS_FILE`, `UNEXPORTED_SYMBOLS_FILE`,
//! `REEXPORTED_FRAMEWORK_NAMES`, `REEXPORTED_LIBRARY_NAMES`, and the dylib install name
//! (`LD_DYLIB_INSTALL_NAME`, `DYLIB_INSTALL_NAME_BASE`).
//!
//! Values are expanded against the target's settings without the toolchain directory settings
//! (`$(SDKROOT)`, `$(TOOLCHAIN_DIR)`, ...), which a target's `SDKROOT = macosx` would otherwise
//! shadow. What is left is either a project path ([`LdPath::Project`]) or a path under a toolchain
//! directory ([`LdPath::Toolchain`]) that [`ToolchainVars::path`] resolves at link time; any other
//! reference is unresolved and the setting is reported by [`link_setting_issues`], so preflight
//! falls back. Preflight and the link call the same functions.
//!
//! The files these settings make the link read (symbol lists, and the libraries `-l` and
//! `-reexport-l` find in the project's search paths) are listed by [`link_setting_inputs`] for
//! the link's cache key and the build receipt.

use crate::pbxproj_build::setting_values::{self, referenced_vars};
use crate::pbxproj_build::{split_shell_words, ResolvedPbxTarget};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Directories that hold other targets' build products. The engine links those products by
/// path (and drops `-l` / `-framework` flags they satisfy), so a search path into one adds
/// nothing and is left out.
const BUILD_PRODUCT_DIR_VARS: &[&str] = &[
    "BUILT_PRODUCTS_DIR",
    "CONFIGURATION_BUILD_DIR",
    "TARGET_BUILD_DIR",
    "BUILD_DIR",
    "BUILD_ROOT",
    "SYMROOT",
    "OBJROOT",
    "PODS_BUILD_DIR",
    "PODS_CONFIGURATION_BUILD_DIR",
    "PODS_XCFRAMEWORKS_BUILD_DIR",
];

/// Settings naming a toolchain directory; resolved by [`ToolchainVars`] at link time.
const TOOLCHAIN_VARS: &[&str] = &[
    "SDKROOT",
    "SDK_DIR",
    "TOOLCHAIN_DIR",
    "DT_TOOLCHAIN_DIR",
    "DEVELOPER_DIR",
    "PLATFORM_DIR",
    "PLATFORM_DEVELOPER_DIR",
];

/// A path a link setting names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LdPath {
    /// In the project or elsewhere on disk, absolute.
    Project(PathBuf),
    /// Under a toolchain directory, still written with its [`TOOLCHAIN_VARS`] reference.
    Toolchain(String),
}

/// The toolchain directories of the build.
#[derive(Debug, Clone)]
pub(crate) struct ToolchainVars {
    vars: BTreeMap<String, String>,
}

impl ToolchainVars {
    pub(crate) fn new(
        sdk: &Path,
        toolchain_usr: &Path,
        developer: &Path,
        platform_dev: &Path,
    ) -> Self {
        let mut vars = BTreeMap::new();
        let mut put = |k: &str, p: &Path| {
            vars.insert(k.to_string(), p.display().to_string());
        };
        put("SDKROOT", sdk);
        put("SDK_DIR", sdk);
        put(
            "TOOLCHAIN_DIR",
            toolchain_usr.parent().unwrap_or(toolchain_usr),
        );
        put(
            "DT_TOOLCHAIN_DIR",
            toolchain_usr.parent().unwrap_or(toolchain_usr),
        );
        put("DEVELOPER_DIR", developer);
        put(
            "PLATFORM_DIR",
            platform_dev.parent().unwrap_or(platform_dev),
        );
        put("PLATFORM_DEVELOPER_DIR", platform_dev);
        Self { vars }
    }

    /// The path `p` names in this toolchain.
    pub(crate) fn path(&self, p: &LdPath) -> PathBuf {
        match p {
            LdPath::Project(path) => path.clone(),
            LdPath::Toolchain(raw) => PathBuf::from(
                crate::pbxproj_build::substitute_build_variables(raw, &self.vars),
            ),
        }
    }
}

/// The target's settings without the toolchain directory settings.
fn project_vars(settings: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    settings
        .iter()
        .filter(|(k, _)| !TOOLCHAIN_VARS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// `value` (already expanded against [`project_vars`]) as a path; `None` when it still names a
/// setting that is neither a toolchain directory nor known.
fn ld_path(value: &str, source_root: &Path) -> Option<LdPath> {
    let refs = referenced_vars(value);
    if refs.is_empty() {
        let p = Path::new(value);
        return Some(LdPath::Project(if p.is_absolute() {
            p.to_path_buf()
        } else {
            source_root.join(p)
        }));
    }
    refs.iter()
        .all(|r| TOOLCHAIN_VARS.contains(&r.as_str()))
        .then(|| LdPath::Toolchain(value.to_string()))
}

/// `LIBRARY_SEARCH_PATHS` entries in order, each once. Entries into build-product directories
/// are left out (see [`BUILD_PRODUCT_DIR_VARS`]). `Err(entry)` for an entry that names an
/// unknown setting or Xcode's recursive `/**` form, which the engine does not flatten.
pub(crate) fn library_search_paths(
    settings: &BTreeMap<String, String>,
    source_root: &Path,
) -> Result<Vec<LdPath>, String> {
    let vars = project_vars(settings);
    let mut out: Vec<LdPath> = Vec::new();
    for entry in setting_values::list(&vars, "LIBRARY_SEARCH_PATHS") {
        let refs = referenced_vars(&entry);
        if refs
            .iter()
            .any(|r| BUILD_PRODUCT_DIR_VARS.contains(&r.as_str()))
        {
            continue;
        }
        let trimmed = entry.trim_end_matches('/');
        if trimmed.ends_with("**") {
            return Err(entry);
        }
        let p = ld_path(trimmed, source_root).ok_or_else(|| entry.clone())?;
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

/// `(linker flag, file)` for `EXPORTED_SYMBOLS_FILE` and `UNEXPORTED_SYMBOLS_FILE`.
/// `Err((setting, value))` for a value naming an unknown setting, and for
/// `SEPARATE_SYMBOL_EDIT = YES` with a list set: Xcode then edits the symbols with `nmedit` after
/// linking, which the engine does not run.
pub(crate) fn symbols_list_files(
    settings: &BTreeMap<String, String>,
    source_root: &Path,
) -> Result<Vec<(&'static str, LdPath)>, (String, String)> {
    let vars = project_vars(settings);
    let mut out = Vec::new();
    for (key, flag) in [
        ("EXPORTED_SYMBOLS_FILE", "-exported_symbols_list"),
        ("UNEXPORTED_SYMBOLS_FILE", "-unexported_symbols_list"),
    ] {
        let Some(value) = setting_values::scalar(&vars, key) else {
            continue;
        };
        let p = ld_path(&value, source_root).ok_or_else(|| (key.to_string(), value.clone()))?;
        out.push((flag, p));
    }
    if !out.is_empty() {
        match setting_values::boolean(settings, "SEPARATE_SYMBOL_EDIT") {
            Ok(None | Some(false)) => {}
            Ok(Some(true)) => return Err(("SEPARATE_SYMBOL_EDIT".into(), "YES".into())),
            Err(v) => return Err(("SEPARATE_SYMBOL_EDIT".into(), v)),
        }
    }
    Ok(out)
}

/// A framework or library name as `-reexport_framework` / `-reexport-l` take it: no path, no
/// option or response-file prefix.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '@', '.'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
}

/// Ld.xcspec arguments of `REEXPORTED_FRAMEWORK_NAMES` (`-Xlinker -reexport_framework -Xlinker
/// <name>`) and `REEXPORTED_LIBRARY_NAMES` (`-Xlinker -reexport-l<name>`). `Err((setting,
/// value))` for a name that is unresolved or is not a plain name.
pub(crate) fn reexport_args(
    settings: &BTreeMap<String, String>,
) -> Result<Vec<String>, (String, String)> {
    let mut out = Vec::new();
    for name in setting_values::list(settings, "REEXPORTED_FRAMEWORK_NAMES") {
        if !plain_name(&name) {
            return Err(("REEXPORTED_FRAMEWORK_NAMES".into(), name));
        }
        out.extend([
            "-Xlinker".to_string(),
            "-reexport_framework".to_string(),
            "-Xlinker".to_string(),
            name,
        ]);
    }
    for name in setting_values::list(settings, "REEXPORTED_LIBRARY_NAMES") {
        if !plain_name(&name) {
            return Err(("REEXPORTED_LIBRARY_NAMES".into(), name));
        }
        out.extend(["-Xlinker".to_string(), format!("-reexport-l{name}")]);
    }
    Ok(out)
}

/// The install name of a dylib or framework whose product path inside its parent directory is
/// `executable_path` (`Foo.framework/Foo`, `libFoo.dylib`): `LD_DYLIB_INSTALL_NAME` when set,
/// else `$(DYLIB_INSTALL_NAME_BASE)/<executable_path>` (Xcode's default for
/// `LD_DYLIB_INSTALL_NAME`), else `@rpath/<executable_path>`. `Err((setting, value))` when the
/// value names an unknown setting.
pub(crate) fn dylib_install_name(
    settings: &BTreeMap<String, String>,
    executable_path: &str,
) -> Result<String, (String, String)> {
    let mut vars = project_vars(settings);
    vars.entry("EXECUTABLE_PATH".into())
        .or_insert_with(|| executable_path.to_string());
    if let Some(v) = setting_values::scalar(&vars, "LD_DYLIB_INSTALL_NAME") {
        if setting_values::has_unresolved(&v) {
            return Err(("LD_DYLIB_INSTALL_NAME".into(), v));
        }
        return Ok(v);
    }
    if let Some(v) = setting_values::scalar(&vars, "DYLIB_INSTALL_NAME_BASE") {
        let base = v.trim_end_matches('/');
        if setting_values::has_unresolved(base) {
            return Err(("DYLIB_INSTALL_NAME_BASE".into(), v));
        }
        if !base.is_empty() {
            return Ok(format!("{base}/{executable_path}"));
        }
    }
    Ok(format!("@rpath/{executable_path}"))
}

/// `MACH_O_TYPE` when it asks for a Mach-O kind the Direct engine does not produce for `target`'s
/// product type on `platform`. Accepts only:
/// - the product type's own default `MACH_O_TYPE` from `product_spec`, or
/// - `staticlib` on `com.apple.product-type.framework` (static frameworks, handled by
///   `cocoapods::is_static_framework_target`).
pub(crate) fn mach_o_type_issue(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Option<(String, String)> {
    let raw = setting_values::scalar(&target.build_settings, "MACH_O_TYPE")?;
    if setting_values::has_unresolved(&raw) {
        return Some(("MACH_O_TYPE".to_string(), raw));
    }
    if target.product_type == "com.apple.product-type.framework"
        && raw.eq_ignore_ascii_case("staticlib")
    {
        return None;
    }
    let expected = crate::product_spec::resolve(&target.product_type, platform)
        .and_then(|spec| spec.get("MACH_O_TYPE").map(str::to_string));
    if expected
        .as_deref()
        .is_some_and(|exp| raw.eq_ignore_ascii_case(exp))
    {
        return None;
    }
    Some(("MACH_O_TYPE".to_string(), raw))
}

/// Embedded-simulator linker entitlement section inputs (`Embedded-Simulator.xcspec`,
/// `_Domain = embedded-simulator`), active only when the target links under an embedded simulator
/// domain.
pub(crate) fn entitlements_section_issues(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Vec<(String, String)> {
    if !super::eligibility::is_embedded_simulator_target(target, platform) {
        return Vec::new();
    }
    let settings = &target.build_settings;
    let mut out = Vec::new();
    for key in ["LD_ENTITLEMENTS_SECTION", "LD_ENTITLEMENTS_SECTION_DER"] {
        if let Some(val) = setting_values::scalar(settings, key) {
            out.push((key.to_string(), val));
        }
    }
    out
}

/// `(setting, value)` of each link setting above that the engine cannot reproduce, for
/// preflight.
pub(crate) fn link_setting_issues(settings: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let root = Path::new("/");
    let mut out = Vec::new();
    if let Err(entry) = library_search_paths(settings, root) {
        out.push(("LIBRARY_SEARCH_PATHS".to_string(), entry));
    }
    if let Err(e) = symbols_list_files(settings, root) {
        out.push(e);
    }
    if let Err(e) = reexport_args(settings) {
        out.push(e);
    }
    if let Err(e) = dylib_install_name(settings, "X.framework/X") {
        out.push(e);
    }
    match setting_values::boolean(settings, "GENERATE_PROFILING_CODE") {
        Ok(None | Some(false)) => {}
        Ok(Some(true)) => out.push(("GENERATE_PROFILING_CODE".to_string(), "YES".to_string())),
        Err(v) => out.push(("GENERATE_PROFILING_CODE".to_string(), v)),
    }
    out
}

/// Files the link reads because of these settings, outside the toolchain (whose files the
/// toolchain digest covers), and the directories whose contents decide which library `-l`
/// finds.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LinkSettingInputs {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) search_dirs: Vec<PathBuf>,
}

/// Library names `-l` / `-reexport-l` / `-weak-l` / `-lazy-l` / `-needed-l` / `-upward-l` ask
/// for in linker flags (also through `-Xlinker` and `-Wl,`), and `-L` directories.
fn library_refs(flags: &[String], source_root: &Path) -> (Vec<String>, Vec<PathBuf>) {
    let mut flat: Vec<&str> = Vec::new();
    for f in flags {
        match f.strip_prefix("-Wl,") {
            Some(rest) => flat.extend(rest.split(',').filter(|p| !p.is_empty())),
            None if f == "-Xlinker" => {}
            None => flat.push(f),
        }
    }
    let mut names = Vec::new();
    let mut dirs = Vec::new();
    let mut i = 0;
    while i < flat.len() {
        let tok = flat[i];
        let next = flat.get(i + 1).copied();
        if tok == "-L" {
            dirs.extend(next.map(|d| source_root.join(d)));
            i += 2;
            continue;
        }
        if let Some(d) = tok.strip_prefix("-L") {
            dirs.push(source_root.join(d));
        } else if tok == "-l" {
            names.extend(next.map(str::to_string));
            i += 2;
            continue;
        } else if let Some(n) = [
            "-reexport-l",
            "-weak-l",
            "-lazy-l",
            "-needed-l",
            "-upward-l",
            "-l",
        ]
        .iter()
        .find_map(|p| tok.strip_prefix(p))
        {
            names.push(n.to_string());
        }
        i += 1;
    }
    names.retain(|n| plain_name(n));
    dirs.retain(|d| !setting_values::has_unresolved(&d.to_string_lossy()));
    (names, dirs)
}

/// See [`LinkSettingInputs`]. `other_ldflags` are the target's `OTHER_LDFLAGS` words and
/// `linked_libraries` the libraries of its Link Binary With Libraries phase (by name, `z` for
/// `libz.tbd`), which the link also passes as `-l`. Settings that do not resolve contribute
/// nothing here; preflight and the link reject them.
pub(crate) fn link_setting_inputs(
    settings: &BTreeMap<String, String>,
    other_ldflags: &[String],
    linked_libraries: &[String],
    source_root: &Path,
) -> LinkSettingInputs {
    let mut out = LinkSettingInputs::default();
    for (_, p) in symbols_list_files(settings, source_root).unwrap_or_default() {
        if let LdPath::Project(p) = p {
            out.files.push(p);
        }
    }
    let mut flags: Vec<String> = other_ldflags.to_vec();
    flags.extend(reexport_args(settings).unwrap_or_default());
    let (mut names, ldflag_dirs) = library_refs(&flags, source_root);
    for lib in linked_libraries {
        if plain_name(lib) && !names.contains(lib) {
            names.push(lib.clone());
        }
    }
    for p in library_search_paths(settings, source_root).unwrap_or_default() {
        if let LdPath::Project(d) = p
            && !out.search_dirs.contains(&d)
        {
            out.search_dirs.push(d);
        }
    }
    for d in ldflag_dirs {
        if !out.search_dirs.contains(&d) {
            out.search_dirs.push(d);
        }
    }
    // ld64's default search: each directory in order, `.tbd`, then `.dylib`, `.so`, `.a`.
    for name in names {
        let found = out.search_dirs.iter().find_map(|d| {
            ["tbd", "dylib", "so", "a"]
                .iter()
                .map(|ext| d.join(format!("lib{name}.{ext}")))
                .find(|p| p.is_file())
        });
        if let Some(f) = found
            && !out.files.contains(&f)
        {
            out.files.push(f);
        }
    }
    out
}

/// A target's `OTHER_LDFLAGS` words, as the link reads them.
pub(crate) fn other_ldflags(settings: &BTreeMap<String, String>) -> Vec<String> {
    settings
        .get("OTHER_LDFLAGS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && !setting_values::is_inherited(t))
        .collect()
}

#[cfg(test)]
#[path = "link_settings_tests.rs"]
mod tests;
