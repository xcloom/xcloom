//! Native host SwiftPM macro plugin compilation, source-tree hashing, and CAS staging.

use super::manifest::{
    extract_balanced_calls, extract_named_string_arg, list_confined_spm_manifests_in_dir,
    read_confined_package_swift,
};
use super::plugin_args::check_custom_macros_allowed;
use super::resolved::{parse_package_resolved_str, parse_package_swift_dependencies};
use super::{CompiledHostMacroPlugin, SpmMacroTargetSpec, HOST_MACRO_STRIPPED_ENV_VARS};
use crate::pbxproj_build::ensure_path_confined_to_source_root;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::swift_syntax::strip_swift_comments;

/// Strip `SDKROOT` and all Apple/Darwin target environment overrides from `cmd` so `swift`
/// targets the native host OS/CPU.
///
/// Every caller runs repository code (`Package.swift` evaluation, macro builds), so the
/// environment is first reduced to the allowlist in [`crate::sandbox::scrub_repo_code_env`]:
/// signing passwords, tokens, and cloud credentials are never passed, in any trust mode.
pub fn strip_darwin_cross_env(cmd: &mut Command) {
    crate::sandbox::scrub_repo_code_env(cmd);
    for var in HOST_MACRO_STRIPPED_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Build the exact CLI argument list for compiling a host Swift macro target on Swift 6.0–6.4+:
/// `swift build --build-system native --package-path <pkg_dir> --target <MacroTarget> -c debug --scratch-path <scratch_dir>`
/// (or `--product <MacroTarget>` when `use_target_flag` is false).
///
/// Passing `--build-system native` avoids Swift 6.4's `SwiftBuild` backend bug where `.macro(...)`
/// targets fail with `Could not find target named '<Macro>-product'` or `Found multiple targets`.
/// Compiling host macros in `debug` avoids multi-minute `-O` optimization of `swift-syntax`.
pub fn build_host_macro_cli_args(
    pkg_dir: &Path,
    scratch_dir: &Path,
    macro_target: &str,
    use_target_flag: bool,
) -> Vec<String> {
    build_host_macro_cli_args_with_system(pkg_dir, scratch_dir, macro_target, use_target_flag, true)
}

/// Build host macro CLI arguments with optional `--build-system native` flag (disabled on fallback
/// for older pre-6.0 Swift toolchains that do not recognize `--build-system`).
pub fn build_host_macro_cli_args_with_system(
    pkg_dir: &Path,
    scratch_dir: &Path,
    macro_target: &str,
    use_target_flag: bool,
    native_build_system: bool,
) -> Vec<String> {
    build_host_macro_cli_args_with_cache(
        pkg_dir,
        scratch_dir,
        macro_target,
        use_target_flag,
        native_build_system,
        None,
    )
}

/// Build host macro CLI arguments with optional `--build-system native` and shared `--cache-path`.
pub fn build_host_macro_cli_args_with_cache(
    pkg_dir: &Path,
    scratch_dir: &Path,
    macro_target: &str,
    use_target_flag: bool,
    native_build_system: bool,
    cache_path: Option<&Path>,
) -> Vec<String> {
    let mut args = vec!["build".to_string()];
    if native_build_system {
        args.push("--build-system".to_string());
        args.push("native".to_string());
    }
    args.extend([
        "--package-path".to_string(),
        pkg_dir.display().to_string(),
        if use_target_flag {
            "--target".to_string()
        } else {
            "--product".to_string()
        },
        macro_target.to_string(),
        "-c".to_string(),
        "debug".to_string(),
        "--scratch-path".to_string(),
        scratch_dir.display().to_string(),
    ]);
    if let Some(cp) = cache_path {
        args.push("--cache-path".to_string());
        args.push(cp.display().to_string());
    }
    args
}

fn resolve_confined_macro_source_dir(spec: &SpmMacroTargetSpec) -> Result<PathBuf> {
    let src_dir = match &spec.custom_path {
        Some(cp) if !cp.trim().is_empty() => {
            let trimmed = cp.trim();
            if Path::new(trimmed).is_absolute() {
                bail!(
                    "SwiftPM macro target '{}' declares absolute custom path '{}'",
                    spec.target_name,
                    trimmed
                );
            }
            spec.package_dir.join(trimmed)
        }
        _ => spec.package_dir.join("Sources").join(&spec.target_name),
    };
    ensure_path_confined_to_source_root(
        &src_dir,
        &spec.package_dir,
        "SwiftPM macro target custom_path",
    )?;
    Ok(src_dir)
}

pub(super) fn is_host_macro_source_file(p: &Path) -> bool {
    let ext = p
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "swift"
            | "c"
            | "m"
            | "mm"
            | "cpp"
            | "cc"
            | "cxx"
            | "h"
            | "hpp"
            | "hh"
            | "modulemap"
            | "def"
    )
}

/// Feed a `Package.resolved` file into a host-macro key. With a known `pin_closure` and a file
/// that parses and pins every package of the closure, only those pins are hashed, so bumping an
/// unrelated app dependency keeps the cached plugin. Otherwise the whole file is hashed: a pin
/// the key leaves out could change the macro, and a closure package the file does not pin under
/// that identity means the narrowed key could miss the pin that actually resolves it.
fn hash_package_resolved_for_macro(
    tag: &[u8],
    bytes: &[u8],
    pin_closure: Option<&BTreeSet<String>>,
    hasher: &mut Sha256,
) {
    let narrowed = pin_closure.and_then(|closure| {
        let raw = std::str::from_utf8(bytes).ok()?;
        let mut pins = parse_package_resolved_str(raw).ok()?;
        pins.retain(|p| closure.contains(&p.identity));
        let pinned: BTreeSet<&str> = pins.iter().map(|p| p.identity.as_str()).collect();
        if closure.iter().any(|id| !pinned.contains(id.as_str())) {
            return None;
        }
        pins.sort_by(|a, b| a.identity.cmp(&b.identity));
        Some(pins)
    });
    let Some(pins) = narrowed else {
        hasher.update(tag);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
        return;
    };
    hasher.update(b"RPINS\0");
    hasher.update(tag);
    for p in pins {
        for field in [
            p.identity.as_str(),
            p.location.as_str(),
            p.revision.as_str(),
            p.version.as_deref().unwrap_or(""),
            p.branch.as_deref().unwrap_or(""),
            p.kind.as_str(),
        ] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
    }
}

fn hash_spm_package_manifests_and_sources(
    pkg_dir: &Path,
    extra_src_dir: Option<&Path>,
    pin_closure: Option<&BTreeSet<String>>,
    hasher: &mut Sha256,
) -> Vec<PathBuf> {
    let mut local_deps = Vec::new();
    if let Ok(manifests) = list_confined_spm_manifests_in_dir(pkg_dir, pkg_dir) {
        for (mpath, content) in manifests {
            if let Some(fname) = mpath.file_name().and_then(|s| s.to_str()) {
                hasher.update(b"M:");
                hasher.update(fname.as_bytes());
                hasher.update(b"\0");
                hasher.update((content.len() as u64).to_le_bytes());
                hasher.update(content.as_bytes());
            }
            let (locals, _) = parse_package_swift_dependencies(&content, pkg_dir);
            for lp in locals {
                if lp.is_dir() && !local_deps.contains(&lp) {
                    local_deps.push(lp);
                }
            }
        }
    }
    if let Ok(bytes) = fs::read(pkg_dir.join("Package.resolved")) {
        hash_package_resolved_for_macro(b"R:Package.resolved\0", &bytes, pin_closure, hasher);
    }
    let sources_root = pkg_dir.join("Sources");
    if sources_root.is_dir() {
        hasher.update(b"S:Sources\0");
        hash_directory_sources(&sources_root, &sources_root, hasher, 0);
    }
    if let Some(extra) = extra_src_dir
        && extra.is_dir()
        && !extra.starts_with(&sources_root)
    {
        hasher.update(b"E:CustomSrc\0");
        hash_directory_sources(extra, extra, hasher, 0);
    }
    local_deps.sort();
    local_deps
}

/// Optional workspace & host SDK inputs folded into the host macro cache hash so updates to
/// root workspace `Package.resolved` pins or the host macOS SDK invalidate cached macro plugins.
#[derive(Debug, Clone, Default)]
pub struct HostMacroHashContext<'a> {
    pub workspace_package_resolved: Option<&'a Path>,
    pub host_macos_sdk_build_version: Option<&'a str>,
}

/// Compute a deterministic full 32-byte (64-hex) content hash for
/// `<cache_dir>/host-macros/<pkg_hash>` covering `Package*.swift`, the `Package.resolved` pins of
/// the macro's dependency closure (`SpmMacroTargetSpec::pin_closure`; the whole file when the
/// closure is unknown or the file does not pin all of it), all helper target Swift/C sources
/// under `Sources/`, transitive local
/// `.package(path: ...)` dependencies, build configuration, host Swift version, the same pins of
/// an optional root workspace `Package.resolved`, and host macOS SDK build version.
pub fn compute_host_macro_pkg_hash_with_context(
    spec: &SpmMacroTargetSpec,
    swift_version: Option<&str>,
    hash_ctx: &HostMacroHashContext<'_>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-host-macro-v4\0debug\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(swift_version.unwrap_or("swift").as_bytes());
    hasher.update(b"\0");
    if let Some(sdk_build) = hash_ctx
        .host_macos_sdk_build_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        hasher.update(b"HSDK\0");
        hasher.update(sdk_build.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(spec.target_name.as_bytes());
    hasher.update(b"\0");

    let custom_src = resolve_confined_macro_source_dir(spec).ok();
    let root_canon =
        fs::canonicalize(&spec.package_dir).unwrap_or_else(|_| spec.package_dir.clone());
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    visited.insert(root_canon.clone());
    let mut queue: Vec<(PathBuf, usize)> = Vec::new();

    let pin_closure = spec.pin_closure.as_ref();
    let initial_locals = hash_spm_package_manifests_and_sources(
        &spec.package_dir,
        custom_src.as_deref(),
        pin_closure,
        &mut hasher,
    );
    if let Some(ws_resolved) = hash_ctx.workspace_package_resolved {
        let local_resolved = spec.package_dir.join("Package.resolved");
        let same_file = fs::canonicalize(ws_resolved)
            .ok()
            .zip(fs::canonicalize(&local_resolved).ok())
            .map(|(a, b)| a == b)
            .unwrap_or_else(|| ws_resolved == local_resolved);
        if !same_file && let Ok(bytes) = fs::read(ws_resolved) {
            hash_package_resolved_for_macro(b"WS_RESOLVED\0", &bytes, pin_closure, &mut hasher);
        }
    }
    for lp in initial_locals {
        let canon = fs::canonicalize(&lp).unwrap_or(lp);
        if visited.insert(canon.clone()) {
            queue.push((canon, 1));
        }
    }

    let mut idx = 0usize;
    while idx < queue.len() {
        let (dep_dir, depth) = queue[idx].clone();
        idx += 1;
        if depth > 16 || !dep_dir.is_dir() {
            continue;
        }
        hasher.update(b"DEP:");
        if let Some(leaf) = dep_dir.file_name().and_then(|s| s.to_str()) {
            hasher.update(leaf.as_bytes());
        }
        hasher.update(b"\0");
        let next_locals =
            hash_spm_package_manifests_and_sources(&dep_dir, None, pin_closure, &mut hasher);
        for lp in next_locals {
            let canon = fs::canonicalize(&lp).unwrap_or(lp);
            if visited.insert(canon.clone()) {
                queue.push((canon, depth + 1));
            }
        }
    }

    hex::encode(hasher.finalize())
}

/// Compute a deterministic full 32-byte (64-hex) content hash for
/// `<cache_dir>/host-macros/<pkg_hash>` without workspace or host SDK context.
pub fn compute_host_macro_pkg_hash(
    spec: &SpmMacroTargetSpec,
    swift_version: Option<&str>,
) -> String {
    compute_host_macro_pkg_hash_with_context(spec, swift_version, &HostMacroHashContext::default())
}

fn hash_directory_sources(root: &Path, dir: &Path, hasher: &mut Sha256, depth: usize) {
    if depth > 10 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if smeta.file_type().is_symlink() {
            continue;
        }
        if smeta.is_dir() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && (name.starts_with('.')
                    || name == "build"
                    || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name))
            {
                continue;
            }
            hash_directory_sources(root, &p, hasher, depth + 1);
        } else if is_host_macro_source_file(&p)
            && let Ok(bytes) = fs::read(&p)
        {
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| {
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                });
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }
}

pub(super) fn macro_plugin_candidate_names(target_name: &str) -> [String; 4] {
    [
        format!("{target_name}-tool"),
        target_name.to_string(),
        format!("{target_name}.wasm"),
        format!("lib{target_name}.wasm"),
    ]
}

pub(crate) fn locate_staged_macro_plugin(scratch_dir: &Path, target_name: &str) -> Option<PathBuf> {
    let staged_dir = scratch_dir.join("staged");
    for cand_name in &macro_plugin_candidate_names(target_name) {
        let p = staged_dir.join(cand_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Locate a compiled macro executable (`<Target>-tool`, `<Target>`) or WebAssembly macro plugin
/// (`<Target>.wasm`, `lib<Target>.wasm`) inside a SwiftPM `--scratch-path` (checking atomically
/// staged plugins first, then native `<triple>/debug` / `release` and SwiftBuild
/// `out/Products/Debug` / `Release` layouts).
pub fn locate_compiled_macro_plugin_in_scratch(
    scratch_dir: &Path,
    target_name: &str,
) -> Option<PathBuf> {
    if let Some(staged) = locate_staged_macro_plugin(scratch_dir, target_name) {
        return Some(staged);
    }
    let candidate_names = macro_plugin_candidate_names(target_name);

    let mut candidate_dirs = vec![
        scratch_dir.join("debug"),
        scratch_dir.join("out/Products/Debug"),
        scratch_dir.join("Products/Debug"),
        scratch_dir.join("plugins/tools/debug"),
        scratch_dir.join("release"),
        scratch_dir.join("out/Products/Release"),
        scratch_dir.join("Products/Release"),
        scratch_dir.join("plugins/tools/release"),
    ];
    if let Ok(entries) = fs::read_dir(scratch_dir) {
        let mut subs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        subs.sort();
        for sub in subs {
            if sub.is_dir() && sub.file_name().and_then(|s| s.to_str()) != Some("staged") {
                candidate_dirs.push(sub.join("debug"));
                candidate_dirs.push(sub.join("out/Products/Debug"));
                candidate_dirs.push(sub.join("Products/Debug"));
                candidate_dirs.push(sub.join("release"));
                candidate_dirs.push(sub.join("out/Products/Release"));
                candidate_dirs.push(sub.join("Products/Release"));
            }
        }
    }

    for dir in candidate_dirs {
        for cand_name in &candidate_names {
            let p = dir.join(cand_name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

pub(super) fn is_unknown_build_system_option(diag: &str) -> bool {
    let lower = diag.to_ascii_lowercase();
    lower.contains("--build-system")
        && (lower.contains("unknown option")
            || lower.contains("unrecognized option")
            || lower.contains("unexpected argument")
            || lower.contains("unknown argument"))
}

pub(super) fn is_missing_macro_product_diag(diag: &str) -> bool {
    diag.contains("no product named")
        || diag.contains("Could not find target named")
        || diag.contains("no target named")
}

fn host_macro_timeout() -> std::time::Duration {
    let secs = std::env::var("XCLOOM_HOST_MACRO_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(600);
    std::time::Duration::from_secs(secs)
}

pub(crate) struct HostMacroFlockGuard {
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl HostMacroFlockGuard {
    pub(crate) fn lock(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("opening host macro lock {}", lock_path.display()))?;
        let lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(file)
            .with_context(|| format!("acquiring exclusive lock on {}", lock_path.display()))?;
        Ok(Self { _lock: lock })
    }
}

pub(crate) fn stage_macro_plugin_atomically(
    scratch_dir: &Path,
    built_bin: &Path,
) -> Result<PathBuf> {
    let staged_dir = scratch_dir.join("staged");
    fs::create_dir_all(&staged_dir)?;
    let leaf = built_bin
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid macro binary path {}", built_bin.display()))?;
    let final_path = staged_dir.join(leaf);
    if built_bin == final_path {
        return Ok(final_path);
    }
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = staged_dir.join(format!(
        ".tmp-{}-{}-{}",
        std::process::id(),
        seq,
        leaf.to_string_lossy()
    ));
    fs::copy(built_bin, &tmp_path).with_context(|| {
        format!(
            "staging host macro plugin {} -> {}",
            built_bin.display(),
            tmp_path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(built_bin) {
            let mode = meta.permissions().mode() | 0o755;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
        }
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "publishing staged host macro plugin {}",
                final_path.display()
            )
        });
    }
    Ok(final_path)
}

pub(crate) fn compiled_macro_from_path(
    spec: &SpmMacroTargetSpec,
    bin_path: PathBuf,
) -> Result<CompiledHostMacroPlugin> {
    let bytes = fs::read(&bin_path)?;
    let sha256_hex = hex::encode(Sha256::digest(&bytes));
    let is_wasm = bin_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| e.eq_ignore_ascii_case("wasm"))
        .unwrap_or(false);
    Ok(CompiledHostMacroPlugin {
        target_name: spec.target_name.clone(),
        module_name: spec.module_name.clone(),
        executable_path: bin_path,
        is_wasm,
        sha256_hex,
    })
}

fn run_host_macro_swift_cmd(
    swift_bin: &Path,
    pkg_dir: &Path,
    args: &[String],
) -> Result<std::process::Output> {
    let mut cmd = Command::new(swift_bin);
    cmd.args(args).current_dir(pkg_dir);
    crate::sandbox::scrub_repo_code_env(&mut cmd);
    strip_darwin_cross_env(&mut cmd);
    crate::sandbox::run_command_with_pgroup_timeout(
        cmd,
        host_macro_timeout(),
        &format!("host macro build ({})", swift_bin.display()),
    )
}

/// Build host macro CLI arguments for building the entire package (without `--target` / `--product`),
/// used as a fallback when `swift build --target <MacroTarget>` exits 0 after compiling objects
/// without linking `<MacroTarget>-tool`.
pub fn build_host_macro_package_cli_args(
    pkg_dir: &Path,
    scratch_dir: &Path,
    native_build_system: bool,
    cache_path: Option<&Path>,
) -> Vec<String> {
    let mut args = vec!["build".to_string()];
    if native_build_system {
        args.push("--build-system".to_string());
        args.push("native".to_string());
    }
    args.extend([
        "--package-path".to_string(),
        pkg_dir.display().to_string(),
        "-c".to_string(),
        "debug".to_string(),
        "--scratch-path".to_string(),
        scratch_dir.display().to_string(),
    ]);
    if let Some(cp) = cache_path {
        args.push("--cache-path".to_string());
        args.push(cp.display().to_string());
    }
    args
}

/// Find a library product in `pkg_dir/Package.swift` whose targets depend on `macro_target`,
/// allowing SwiftPM to link `<macro_target>-tool` without building unrelated test/executable targets.
pub(super) fn find_enclosing_macro_library_product(
    pkg_dir: &Path,
    macro_target: &str,
) -> Option<String> {
    let raw = read_confined_package_swift(pkg_dir, pkg_dir, None).ok()?;
    let clean = strip_swift_comments(&raw);
    let quoted_macro = format!("\"{macro_target}\"");

    let mut consumer_targets: BTreeSet<String> = BTreeSet::new();
    for call_body in extract_balanced_calls(&clean, ".target(") {
        if let Some(tname) = extract_named_string_arg(call_body, "name")
            && call_body.contains(&quoted_macro)
            && tname != macro_target
        {
            consumer_targets.insert(tname);
        }
    }
    if consumer_targets.is_empty() {
        return None;
    }

    for lib_body in extract_balanced_calls(&clean, ".library(") {
        let Some(pname) = extract_named_string_arg(lib_body, "name") else {
            continue;
        };
        if consumer_targets
            .iter()
            .any(|t| lib_body.contains(&format!("\"{t}\"")))
        {
            return Some(pname);
        }
    }
    None
}

fn resolve_built_macro_plugin_path(
    swift_bin: &Path,
    spec: &SpmMacroTargetSpec,
    scratch_dir: &Path,
    effective_args: &[String],
) -> Option<PathBuf> {
    let mut show_args = effective_args.to_vec();
    show_args.push("--show-bin-path".into());
    let from_show_bin = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &show_args)
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let dir = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
            for name in macro_plugin_candidate_names(&spec.target_name) {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        });
    from_show_bin
        .or_else(|| locate_compiled_macro_plugin_in_scratch(scratch_dir, &spec.target_name))
}

/// Compile a custom SwiftPM `.macro(...)` target natively for the **host** machine under
/// `<cache_dir>/host-macros/<pkg_hash>`, gated by `allow_untrusted_plugins`, serialized across
/// concurrent processes with a per-hash `flock`, and staged atomically.
pub fn compile_host_macro_target(
    swift_bin: &Path,
    spec: &SpmMacroTargetSpec,
    cache_dir: &Path,
    swift_version: Option<&str>,
    allow_untrusted_plugins: bool,
) -> Result<CompiledHostMacroPlugin> {
    compile_host_macro_target_with_context(
        swift_bin,
        spec,
        cache_dir,
        swift_version,
        allow_untrusted_plugins,
        &HostMacroHashContext::default(),
    )
}

/// Like [`compile_host_macro_target`], incorporating optional workspace `Package.resolved` and
/// host macOS SDK build version into the `<pkg_hash>` cache directory key.
pub fn compile_host_macro_target_with_context(
    swift_bin: &Path,
    spec: &SpmMacroTargetSpec,
    cache_dir: &Path,
    swift_version: Option<&str>,
    allow_untrusted_plugins: bool,
    hash_ctx: &HostMacroHashContext<'_>,
) -> Result<CompiledHostMacroPlugin> {
    check_custom_macros_allowed(std::slice::from_ref(spec), allow_untrusted_plugins)?;
    let _confined_src = resolve_confined_macro_source_dir(spec)?;

    let pkg_hash = compute_host_macro_pkg_hash_with_context(spec, swift_version, hash_ctx);
    let host_macros_root = cache_dir.join("host-macros");
    let shared_spm_cache = host_macros_root.join("_spm-cache");
    let scratch_dir = host_macros_root.join(&pkg_hash);
    fs::create_dir_all(&scratch_dir)?;

    // Fast path: reuse atomically staged host macro executable without taking the build lock.
    if let Some(existing) = locate_staged_macro_plugin(&scratch_dir, &spec.target_name) {
        return compiled_macro_from_path(spec, existing);
    }

    let _flock_guard =
        HostMacroFlockGuard::lock(&host_macros_root.join(format!(".{pkg_hash}.lock")))?;

    // Re-check cache after acquiring the per-hash lock (another worker may have just finished).
    if let Some(existing) = locate_compiled_macro_plugin_in_scratch(&scratch_dir, &spec.target_name)
    {
        let staged = stage_macro_plugin_atomically(&scratch_dir, &existing)?;
        return compiled_macro_from_path(spec, staged);
    }

    // Try `--target` BEFORE `--product` for `.macro` targets (SwiftPM macro targets rarely expose an
    // identically named product, so trying `--target` first saves an entire failed SwiftPM invocation).
    let mut use_native_build_system = true;
    let mut effective_args = build_host_macro_cli_args_with_cache(
        &spec.package_dir,
        &scratch_dir,
        &spec.target_name,
        true,
        use_native_build_system,
        Some(&shared_spm_cache),
    );
    let mut out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;

    if !out.status.success() {
        let diag = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        if is_unknown_build_system_option(&diag) {
            // Pre-6.0 Swift toolchain fallback without `--build-system native`
            use_native_build_system = false;
            effective_args = build_host_macro_cli_args_with_cache(
                &spec.package_dir,
                &scratch_dir,
                &spec.target_name,
                true,
                false,
                Some(&shared_spm_cache),
            );
            out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;
            if !out.status.success() {
                let diag2 = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stderr),
                    String::from_utf8_lossy(&out.stdout)
                );
                if is_missing_macro_product_diag(&diag2) {
                    effective_args = build_host_macro_cli_args_with_cache(
                        &spec.package_dir,
                        &scratch_dir,
                        &spec.target_name,
                        false,
                        false,
                        Some(&shared_spm_cache),
                    );
                    out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;
                }
            }
        } else if is_missing_macro_product_diag(&diag) {
            effective_args = build_host_macro_cli_args_with_cache(
                &spec.package_dir,
                &scratch_dir,
                &spec.target_name,
                false,
                use_native_build_system,
                Some(&shared_spm_cache),
            );
            out = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &effective_args)?;
        }

        if !out.status.success() {
            bail!(
                "host Swift macro build failed for '{}' ({}):\n{}{}",
                spec.target_name,
                xcloom_core::process_guard::exit_label(&out.status),
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }

    // Try `--show-bin-path` first, then deterministic scratch scan.
    let mut bin_path =
        resolve_built_macro_plugin_path(swift_bin, spec, &scratch_dir, &effective_args);

    // SwiftPM's `--build-system native --target <MacroTarget>` can exit 0 after compiling `.o`
    // files WITHOUT linking `<MacroTarget>-tool`. Fall back to building the enclosing library
    // product (if any) or the whole package so SwiftPM links `<MacroTarget>-tool`.
    if bin_path.is_none()
        && let Some(enclosing_product) =
            find_enclosing_macro_library_product(&spec.package_dir, &spec.target_name)
    {
        let prod_args = build_host_macro_cli_args_with_cache(
            &spec.package_dir,
            &scratch_dir,
            &enclosing_product,
            false,
            use_native_build_system,
            Some(&shared_spm_cache),
        );
        if let Ok(prod_out) = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &prod_args)
            && prod_out.status.success()
        {
            effective_args = prod_args;
            bin_path =
                resolve_built_macro_plugin_path(swift_bin, spec, &scratch_dir, &effective_args);
        }
    }

    if bin_path.is_none() {
        let pkg_args = build_host_macro_package_cli_args(
            &spec.package_dir,
            &scratch_dir,
            use_native_build_system,
            Some(&shared_spm_cache),
        );
        if let Ok(pkg_out) = run_host_macro_swift_cmd(swift_bin, &spec.package_dir, &pkg_args)
            && pkg_out.status.success()
        {
            effective_args = pkg_args;
            bin_path =
                resolve_built_macro_plugin_path(swift_bin, spec, &scratch_dir, &effective_args);
        }
    }

    let bin_path = bin_path.ok_or_else(|| {
        anyhow::anyhow!(
            "host macro build succeeded for '{}', but plugin binary/wasm was not found in {}",
            spec.target_name,
            scratch_dir.display()
        )
    })?;

    let staged_path = stage_macro_plugin_atomically(&scratch_dir, &bin_path)?;
    compiled_macro_from_path(spec, staged_path)
}
