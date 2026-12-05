//! Path confinement for project-supplied compiler and linker flags.
//!
//! `OTHER_CFLAGS`, `OTHER_SWIFT_FLAGS`, `OTHER_LDFLAGS`, and per-file `COMPILER_FLAGS` come
//! from the repository. Many flags name a file the compiler or linker reads (`-include`,
//! `-ivfsoverlay`, `-Wl,-sectcreate,...`) or writes (`-MF`, `--serialize-diagnostics`,
//! `-module-cache-path`, `-Wl,-map,...`). This module classifies those flags, including
//! forwarded forms (`-Xclang`, `-Xcc`, `-Xlinker`, `-Wl,`, `-Wa,`, `-Wp,`, `-Xfrontend`), and
//! enforces:
//!
//! - writes: rejected in untrusted builds; confined to the build directories in trusted builds;
//! - reads: confined to the source tree, SDK, toolchain, and build directories in untrusted
//!   builds (unrestricted in trusted builds);
//! - tool-selection flags (`-B`, `--ld-path=`, `-fuse-ld=/path`, `-tools-directory`,
//!   `-lto_library`, `--config=`): rejected in untrusted builds.
//!
//! Source-level reads (assembler `.incbin`, `#include` of absolute paths) cannot be caught by
//! flag inspection; untrusted builds additionally run inside the OS sandbox (`crate::sandbox`).

use crate::sandbox::{lexical_normalize, path_within_roots};
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

/// Error code reported for a flag whose path argument violates the build's trust policy.
pub const FLAG_PATH_CODE: &str = "XCLOOM-LINUX-FLAG-PATH";

/// Which tool consumes a flag list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagDialect {
    /// `clang` driver (and `-Xclang` / `-Wa,` / `-Xcc` forwarded options).
    Clang,
    /// `clang` preprocessor options forwarded with `-Wp,` / `-Xpreprocessor`.
    Preprocessor,
    /// `swiftc` driver / frontend.
    Swift,
    /// `ld64` / `ld64.lld`.
    Linker,
}

/// Trust policy for flag paths.
#[derive(Debug, Clone)]
pub struct FlagPathPolicy {
    /// `false` for untrusted builds.
    pub trusted: bool,
    /// Directory relative flag paths resolve against (the compiler's working directory).
    pub base_dir: PathBuf,
    /// Roots untrusted builds may read (source tree, SDK, toolchain, build dirs).
    pub read_roots: Vec<PathBuf>,
    /// Roots any build may write (work directory, object cache).
    pub write_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Exec,
    /// Consumes arguments that are not filesystem paths.
    NoPath,
}

struct FlagSpec {
    name: &'static str,
    access: Access,
    /// Number of following tokens consumed in separate form; the path (if any) is the last.
    arity: usize,
    /// Accept `-Xvalue` / `-X=value` joined form.
    joined: bool,
}

const fn f(name: &'static str, access: Access, arity: usize, joined: bool) -> FlagSpec {
    FlagSpec {
        name,
        access,
        arity,
        joined,
    }
}

use Access::{Exec, NoPath, Read, Write};

const CLANG_FLAGS: &[FlagSpec] = &[
    // Writes
    f("-o", Write, 1, true),
    f("-MF", Write, 1, true),
    f("-MJ", Write, 1, true),
    f("-serialize-diagnostics", Write, 1, false),
    f("--serialize-diagnostics", Write, 1, true),
    f("-dependency-file", Write, 1, true),
    f("-dependency-dot", Write, 1, true),
    f("-header-include-file", Write, 1, true),
    f("-fmodules-cache-path", Write, 1, true),
    f("-fmodules-user-build-path", Write, 1, true),
    f("-ftime-trace-granularity", NoPath, 1, true),
    f("-ftime-trace", Write, 0, true),
    f("-ftime-trace-file", Write, 1, true),
    f("-fcrash-diagnostics-dir", Write, 1, true),
    f("-index-store-path", Write, 1, true),
    f("-fmodule-output", Write, 0, true),
    f("-foptimization-record-file", Write, 1, true),
    f("-split-dwarf-file", Write, 1, true),
    f("-split-dwarf-output", Write, 1, true),
    f("-module-dependency-dir", Write, 1, true),
    f("-working-directory", Write, 1, true),
    f("-emit-pch", Write, 0, false),
    // Reads
    f("-I", Read, 1, true),
    f("-isystem", Read, 1, true),
    f("-iquote", Read, 1, true),
    f("-idirafter", Read, 1, true),
    f("-iframework", Read, 1, true),
    f("-iframeworkwithsysroot", Read, 1, true),
    f("-isystem-after", Read, 1, true),
    f("-F", Read, 1, true),
    f("-include", Read, 1, true),
    f("-imacros", Read, 1, true),
    f("-include-pch", Read, 1, true),
    f("-isysroot", Read, 1, true),
    f("--sysroot", Read, 1, true),
    f("-L", Read, 1, true),
    f("-fmodule-map-file", Read, 1, true),
    f("-fprebuilt-module-path", Read, 1, true),
    f("-fmodule-file", Read, 1, true),
    f("-ivfsoverlay", Read, 1, true),
    f("-vfsoverlay", Read, 1, true),
    f("-fprofile-instr-use", Read, 0, true),
    f("-fprofile-use", Read, 0, true),
    f("-fprofile-sample-use", Read, 1, true),
    f("-fprofile-list", Read, 1, true),
    f("-fprofile-remapping-file", Read, 1, true),
    f("-fsanitize-ignorelist", Read, 1, true),
    f("-fsanitize-blacklist", Read, 1, true),
    f("-fsanitize-coverage-allowlist", Read, 1, true),
    f("-fsanitize-coverage-ignorelist", Read, 1, true),
    f("-fxray-always-instrument", Read, 1, true),
    f("-fxray-never-instrument", Read, 1, true),
    f("-fxray-attr-list", Read, 1, true),
    f("-resource-dir", Read, 1, true),
    f("-iprefix", Read, 1, true),
    f("-iwithprefix", Read, 1, true),
    f("-iwithprefixbefore", Read, 1, true),
    f("-iwithsysroot", Read, 1, true),
    f("-cxx-isystem", Read, 1, true),
    f("-fbuild-session-file", Read, 1, true),
    f("-fapinotes-cache-path", Read, 1, true),
    f("-iapinotes-modules", Read, 1, true),
    f("-fembed-offload-object", Read, 1, true),
    f("-fmodules-embed-file", Read, 1, true),
    f("-main-file-name", NoPath, 1, false),
    // Tool selection / configuration injection
    f("-B", Exec, 1, true),
    f("--ld-path", Exec, 1, true),
    f("--gcc-toolchain", Exec, 1, true),
    f("--gcc-install-dir", Exec, 1, true),
    f("-ccc-install-dir", Exec, 1, true),
    f("-ccc-gcc-name", Exec, 1, true),
    f("--config", Exec, 1, true),
    f("--config-system-dir", Exec, 1, true),
    f("--config-user-dir", Exec, 1, true),
    f("-fpass-plugin", Exec, 1, true),
    f("-fplugin", Exec, 1, true),
    f("-load", Exec, 1, true),
    f("-plugin", Exec, 1, true),
    f("-add-plugin", Exec, 1, true),
    // Non-path arguments (consumed so they are not mistaken for paths)
    f("-target", NoPath, 1, false),
    f("--target", NoPath, 1, true),
    f("-arch", NoPath, 1, false),
    f("-x", NoPath, 1, true),
    f("-MT", NoPath, 1, true),
    f("-MQ", NoPath, 1, true),
    f("-D", NoPath, 1, true),
    f("-U", NoPath, 1, true),
    f("-mllvm", NoPath, 1, false),
    f("-Xanalyzer", NoPath, 1, false),
    f("-fdebug-prefix-map", NoPath, 1, true),
    f("-ffile-prefix-map", NoPath, 1, true),
    f("-fmacro-prefix-map", NoPath, 1, true),
    f("-fcoverage-prefix-map", NoPath, 1, true),
    f("-fdebug-compilation-dir", NoPath, 1, true),
    f("-ffile-compilation-dir", NoPath, 1, true),
    f("-fcoverage-compilation-dir", NoPath, 1, true),
    f("-install_name", NoPath, 1, false),
    f("-rpath", NoPath, 1, false),
    f("-framework", NoPath, 1, false),
    f("-weak_framework", NoPath, 1, false),
];

const PREPROCESSOR_FLAGS: &[FlagSpec] = &[
    f("-MD", Write, 1, true),
    f("-MMD", Write, 1, true),
    f("-MF", Write, 1, true),
    f("-o", Write, 1, true),
    f("-MT", NoPath, 1, true),
    f("-MQ", NoPath, 1, true),
];

const SWIFT_FLAGS: &[FlagSpec] = &[
    // Writes
    f("-o", Write, 1, false),
    f("-module-cache-path", Write, 1, true),
    f("-index-store-path", Write, 1, true),
    f("-serialize-diagnostics-path", Write, 1, true),
    f("-output-file-map", Write, 1, true),
    f("-save-optimization-record-path", Write, 1, true),
    f("-pch-output-dir", Write, 1, true),
    f("-working-directory", Write, 1, true),
    f("-cas-path", Write, 1, true),
    f("-sdk-module-cache-path", Write, 1, true),
    f("-symbol-graph-output-dir", Write, 1, true),
    f("-index-unit-output-path", Write, 1, true),
    f("-dump-migration-states-dir", Write, 1, true),
    // Reads
    f("-I", Read, 1, true),
    f("-Isystem", Read, 1, true),
    f("-F", Read, 1, true),
    f("-Fsystem", Read, 1, true),
    f("-L", Read, 1, true),
    f("-sdk", Read, 1, true),
    f("-resource-dir", Read, 1, true),
    f("-import-objc-header", Read, 1, true),
    f("-vfsoverlay", Read, 1, true),
    f("-explicit-swift-module-map-file", Read, 1, true),
    f("-swift-module-file", Read, 1, true),
    f("-api-diff-data-file", Read, 1, true),
    f("-api-diff-data-dir", Read, 1, true),
    f("-prebuilt-module-cache-path", Read, 1, true),
    f("-access-notes-path", Read, 1, true),
    f("-const-gather-protocols-file", Read, 1, true),
    f("-blocklist-file", Read, 1, true),
    // Tool selection
    f("-tools-directory", Exec, 1, true),
    f("-ld-path", Exec, 1, true),
    f("-driver-use-frontend-path", Exec, 1, true),
    // Non-path arguments
    f("-module-name", NoPath, 1, false),
    f("-target", NoPath, 1, true),
    f("-target-variant", NoPath, 1, true),
    f("-swift-version", NoPath, 1, false),
    f("-D", NoPath, 1, true),
    f("-module-link-name", NoPath, 1, false),
    f("-package-name", NoPath, 1, false),
    f("-debug-prefix-map", NoPath, 1, false),
    f("-file-prefix-map", NoPath, 1, false),
    f("-coverage-prefix-map", NoPath, 1, false),
    f("-enable-experimental-feature", NoPath, 1, false),
    f("-enable-upcoming-feature", NoPath, 1, false),
    f("-Xllvm", NoPath, 1, false),
    f("-runtime-compatibility-version", NoPath, 1, false),
];

const LINKER_FLAGS: &[FlagSpec] = &[
    // Writes
    f("-o", Write, 1, false),
    f("-map", Write, 1, false),
    f("--map", Write, 1, true),
    f("-dependency_info", Write, 1, false),
    f("-object_path_lto", Write, 1, false),
    f("-cache_path_lto", Write, 1, false),
    f("--reproduce", Write, 1, true),
    f("-reproduce", Write, 1, false),
    f("--lto-obj-path", Write, 1, true),
    f("--thinlto-cache-dir", Write, 1, true),
    f("--time-trace-file", Write, 1, true),
    // Reads
    f("-L", Read, 1, true),
    f("-F", Read, 1, true),
    f("-syslibroot", Read, 1, false),
    f("-order_file", Read, 1, false),
    f("-exported_symbols_list", Read, 1, false),
    f("-unexported_symbols_list", Read, 1, false),
    f("-reexported_symbols_list", Read, 1, false),
    f("-filelist", Read, 1, false),
    f("-force_load", Read, 1, false),
    f("-reexport_library", Read, 1, false),
    f("-weak_library", Read, 1, false),
    f("-upward_library", Read, 1, false),
    f("-lazy_library", Read, 1, false),
    f("-load_hidden", Read, 1, false),
    f("-needed_library", Read, 1, false),
    f("-alias_list", Read, 1, false),
    f("-interposable_list", Read, 1, false),
    f("-bundle_loader", Read, 1, false),
    f("-dylib_file", Read, 1, false),
    f("-add_ast_path", Read, 1, false),
    f("-sectcreate", Read, 3, false),
    f("-segcreate", Read, 3, false),
    f("-sectorder", Read, 3, false),
    // Tool selection
    f("-lto_library", Exec, 1, false),
    // Non-path arguments
    f("-install_name", NoPath, 1, false),
    f("-rpath", NoPath, 1, false),
    f("-e", NoPath, 1, false),
    f("-u", NoPath, 1, false),
    f("-U", NoPath, 1, false),
    f("-framework", NoPath, 1, false),
    f("-weak_framework", NoPath, 1, false),
    f("-needed_framework", NoPath, 1, false),
    f("-platform_version", NoPath, 3, false),
    f("-sectalign", NoPath, 3, false),
    f("-segprot", NoPath, 3, false),
    f("-exported_symbol", NoPath, 1, false),
    f("-unexported_symbol", NoPath, 1, false),
    f("-alias", NoPath, 2, false),
    f("-headerpad", NoPath, 1, false),
    f("-current_version", NoPath, 1, false),
    f("-compatibility_version", NoPath, 1, false),
    f("-mllvm", NoPath, 1, false),
    f("-arch", NoPath, 1, false),
    f("-objc_abi_version", NoPath, 1, false),
];

fn table(d: FlagDialect) -> &'static [FlagSpec] {
    match d {
        FlagDialect::Clang => CLANG_FLAGS,
        FlagDialect::Preprocessor => PREPROCESSOR_FLAGS,
        FlagDialect::Swift => SWIFT_FLAGS,
        FlagDialect::Linker => LINKER_FLAGS,
    }
}

/// Match `tok` against the dialect table (longest name first).
/// Returns `(spec, Some(joined_value))` for the joined form or `(spec, None)` for the separate form.
fn match_flag(d: FlagDialect, tok: &str) -> Option<(&'static FlagSpec, Option<String>)> {
    let mut best: Option<(&'static FlagSpec, Option<String>)> = None;
    let mut best_len = 0usize;
    let mut consider = |spec: &'static FlagSpec| {
        if spec.name.len() <= best_len {
            return;
        }
        if tok == spec.name {
            best = Some((spec, None));
            best_len = spec.name.len();
        } else if let Some(rest) = tok.strip_prefix(spec.name) {
            if let Some(v) = rest.strip_prefix('=') {
                best = Some((spec, Some(v.to_string())));
                best_len = spec.name.len();
            } else if spec.joined && !rest.is_empty() {
                // `-o` joined form must not swallow `-objc...` / `-object` style options.
                if spec.name == "-o" && rest.starts_with('b') {
                    return;
                }
                best = Some((spec, Some(rest.to_string())));
                best_len = spec.name.len();
            }
        }
    };
    for spec in table(d) {
        consider(spec);
    }
    if d == FlagDialect::Preprocessor {
        for spec in CLANG_FLAGS {
            consider(spec);
        }
    }
    best
}

fn looks_like_path(v: &str) -> bool {
    v.starts_with('/')
        || v.starts_with('~')
        || v == ".."
        || v.starts_with("../")
        || v.contains("/../")
}

impl FlagPathPolicy {
    fn resolve(&self, v: &str) -> PathBuf {
        let p = Path::new(v);
        if p.is_absolute() {
            lexical_normalize(p)
        } else {
            lexical_normalize(&self.base_dir.join(p))
        }
    }

    fn check(&self, label: &str, flag: &str, access: Access, value: &str) -> Result<()> {
        let v = value.trim();
        match access {
            Access::NoPath => Ok(()),
            Access::Exec => {
                if self.trusted {
                    return Ok(());
                }
                bail!(
                    "{FLAG_PATH_CODE}: {label}: tool-selection flag '{flag} {v}' is not allowed in untrusted builds"
                )
            }
            Access::Write => {
                if !self.trusted {
                    bail!(
                        "{FLAG_PATH_CODE}: {label}: output-path flag '{flag} {v}' is not allowed in untrusted builds (xcloom chooses all output paths)"
                    );
                }
                if v.starts_with('~') {
                    bail!("{FLAG_PATH_CODE}: {label}: '{flag} {v}' writes outside the build directory");
                }
                let p = if v.is_empty() {
                    self.base_dir.clone()
                } else {
                    self.resolve(v)
                };
                if path_within_roots(&p, &self.write_roots) {
                    Ok(())
                } else {
                    bail!(
                        "{FLAG_PATH_CODE}: {label}: '{flag} {v}' writes to {} outside the build directories ({})",
                        p.display(),
                        self.write_roots
                            .iter()
                            .map(|r| r.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Access::Read => {
                if self.trusted || v.is_empty() {
                    return Ok(());
                }
                if v.starts_with('~') {
                    bail!("{FLAG_PATH_CODE}: {label}: '{flag} {v}' reads from the home directory in an untrusted build");
                }
                let p = self.resolve(v);
                let mut roots = self.read_roots.clone();
                roots.extend(self.write_roots.iter().cloned());
                if path_within_roots(&p, &roots) {
                    Ok(())
                } else {
                    bail!(
                        "{FLAG_PATH_CODE}: {label}: '{flag} {v}' reads {} outside the source tree, SDK, and toolchain in an untrusted build",
                        p.display()
                    )
                }
            }
        }
    }
}

fn is_allowed_macho_at_token(spec_name: &str, value: &str, base_dir: &Path) -> bool {
    if !matches!(spec_name, "-rpath" | "-install_name") {
        return false;
    }
    if !crate::pbxproj_build::is_macho_dyld_rpath_token(value) {
        return false;
    }
    let rel = &value[1..];
    !base_dir.join(rel).exists() && !Path::new(rel).exists()
}

/// Forwarded tokens are concatenated per consuming tool, in order, exactly as the driver
/// passes them on (`-Xlinker -map -Xlinker /x` reaches the linker as `-map /x`).
fn push_forwarded(streams: &mut Vec<(FlagDialect, Vec<String>)>, d: FlagDialect, toks: &[String]) {
    if let Some((_, v)) = streams.iter_mut().find(|(fd, _)| *fd == d) {
        v.extend_from_slice(toks);
    } else {
        streams.push((d, toks.to_vec()));
    }
}

/// Validate every path-bearing flag in `flags` for `dialect` against `policy`.
/// `label` names the build setting (e.g. `target 'App' OTHER_CFLAGS`) for error messages.
pub fn validate_flag_paths(
    flags: &[String],
    dialect: FlagDialect,
    policy: &FlagPathPolicy,
    label: &str,
) -> Result<()> {
    let mut forwarded: Vec<(FlagDialect, Vec<String>)> = Vec::new();
    let mut i = 0usize;
    while i < flags.len() {
        let tok = flags[i].trim();
        i += 1;
        if tok.is_empty() {
            continue;
        }
        // Forwarding wrappers: route the forwarded token(s) to the consuming tool's dialect.
        let forward_next = match (dialect, tok) {
            (FlagDialect::Clang | FlagDialect::Preprocessor, "-Xclang" | "-Xassembler") => {
                Some(FlagDialect::Clang)
            }
            (FlagDialect::Clang | FlagDialect::Preprocessor, "-Xpreprocessor") => {
                Some(FlagDialect::Preprocessor)
            }
            (_, "-Xlinker") => Some(FlagDialect::Linker),
            (FlagDialect::Swift, "-Xcc" | "-Xclang-linker") => Some(FlagDialect::Clang),
            (FlagDialect::Swift, "-Xfrontend") => Some(FlagDialect::Swift),
            (FlagDialect::Clang, t) if t.starts_with("-Xarch_") => Some(FlagDialect::Clang),
            _ => None,
        };
        if let Some(fd) = forward_next {
            if let Some(next) = flags.get(i) {
                push_forwarded(&mut forwarded, fd, std::slice::from_ref(next));
                i += 1;
            }
            continue;
        }
        if let Some((pfx, fd)) = [
            ("-Xfrontend=", FlagDialect::Swift),
            ("-Xcc=", FlagDialect::Clang),
            ("-Xclang=", FlagDialect::Clang),
            ("-Xlinker=", FlagDialect::Linker),
        ]
        .into_iter()
        .find(|(p, _)| tok.starts_with(p))
        {
            push_forwarded(&mut forwarded, fd, &[tok[pfx.len()..].to_string()]);
            continue;
        }
        if let Some((rest, fd)) = tok
            .strip_prefix("-Wl,")
            .map(|r| (r, FlagDialect::Linker))
            .or_else(|| tok.strip_prefix("-Wa,").map(|r| (r, FlagDialect::Clang)))
            .or_else(|| {
                tok.strip_prefix("-Wp,")
                    .map(|r| (r, FlagDialect::Preprocessor))
            })
        {
            let parts: Vec<String> = rest.split(',').map(str::to_string).collect();
            push_forwarded(&mut forwarded, fd, &parts);
            continue;
        }

        if tok.starts_with('@') {
            bail!("{FLAG_PATH_CODE}: {label}: response-file flag '{tok}' is not allowed");
        }

        if let Some((spec, joined)) = match_flag(dialect, tok) {
            // Bare clang `-save-temps` / `-save-temps=cwd` writes into the working directory.
            let value = match joined {
                Some(v) => {
                    let vt = v.trim();
                    if vt.starts_with('@')
                        && !is_allowed_macho_at_token(spec.name, vt, &policy.base_dir)
                    {
                        bail!(
                            "{FLAG_PATH_CODE}: {label}: response-file argument '{v}' on '{}' is not allowed",
                            spec.name
                        );
                    }
                    v
                }
                None if spec.arity == 0 => String::new(),
                None => {
                    let start = i;
                    i = (i + spec.arity).min(flags.len());
                    for consumed in &flags[start..i] {
                        let ct = consumed.trim();
                        if ct.starts_with('@')
                            && !is_allowed_macho_at_token(spec.name, ct, &policy.base_dir)
                        {
                            bail!(
                                "{FLAG_PATH_CODE}: {label}: response-file argument '{consumed}' on '{}' is not allowed",
                                spec.name
                            );
                        }
                    }
                    flags[start..i].last().cloned().unwrap_or_default()
                }
            };
            policy.check(label, spec.name, spec.access, &value)?;
            continue;
        }
        if dialect != FlagDialect::Linker && (tok == "-save-temps" || tok == "-save-temps=cwd") {
            policy.check(label, tok, Access::Write, "")?;
            continue;
        }
        if dialect == FlagDialect::Swift
            && tok.starts_with("-emit-")
            && (tok.ends_with("-path")
                || tok.ends_with("-dir")
                || tok.contains("-path=")
                || tok.contains("-dir="))
        {
            let value = match tok.split_once('=') {
                Some((_, v)) => v.to_string(),
                None => {
                    let v = flags.get(i).cloned().unwrap_or_default();
                    i += 1;
                    v
                }
            };
            policy.check(label, tok, Access::Write, &value)?;
            continue;
        }
        if dialect != FlagDialect::Linker && tok.starts_with("-fuse-ld=") {
            let v = &tok["-fuse-ld=".len()..];
            if v.contains('/') {
                policy.check(label, "-fuse-ld=", Access::Exec, v)?;
            }
            continue;
        }
        // Generic catch for unknown flags in untrusted builds: any path-shaped value
        // (`/abs`, `~`, `..`) must stay inside the readable roots.
        if !policy.trusted {
            let candidate = if tok.starts_with('-') {
                tok.split_once('=').map(|(_, v)| v)
            } else {
                Some(tok)
            };
            if let Some(v) = candidate.filter(|v| looks_like_path(v)) {
                policy.check(label, tok, Access::Read, v)?;
            }
        }
    }
    for (fd, toks) in forwarded {
        validate_flag_paths(&toks, fd, policy, label)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn policy(trusted: bool) -> (tempfile::TempDir, FlagPathPolicy) {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("src");
        let work = td.path().join("work");
        let sdk = td.path().join("sdk");
        for d in [&src, &work, &sdk] {
            std::fs::create_dir_all(d).unwrap();
        }
        let p = FlagPathPolicy {
            trusted,
            base_dir: src.clone(),
            read_roots: vec![src, sdk],
            write_roots: vec![work],
        };
        (td, p)
    }

    fn sw(s: &str) -> Vec<String> {
        crate::pbxproj_build::split_shell_words(s)
    }

    #[test]
    fn untrusted_rejects_dependency_and_diagnostic_output_flags_in_all_forwarded_forms() {
        let (_td, p) = policy(false);
        for raw in [
            "-MD -MF /tmp/x/written.txt -MT 'ssh-ed25519 AAAA x'",
            "-MFrelative.d",
            "--serialize-diagnostics /tmp/d.dia",
            "-Xclang -dependency-file -Xclang /tmp/d",
            "-Wp,-MD,/tmp/d.d",
            "-Wp,-MMD,dep.d",
            "-fmodules-cache-path=/tmp/mc",
            "-working-directory /tmp",
            "-save-temps",
            "-ftime-trace=/tmp/trace.json",
        ] {
            let err =
                validate_flag_paths(&sw(raw), FlagDialect::Clang, &p, "OTHER_CFLAGS").unwrap_err();
            assert!(err.to_string().contains(FLAG_PATH_CODE), "{raw}: {err}");
        }
        for raw in [
            "-module-cache-path /tmp/m",
            "-serialize-diagnostics-path /tmp/d",
            "-emit-dependencies-path /tmp/d",
            "-Xfrontend -emit-loaded-module-trace-path -Xfrontend /tmp/t",
            "-Xcc -MF -Xcc /tmp/d",
            "-index-store-path /tmp/idx",
        ] {
            assert!(
                validate_flag_paths(&sw(raw), FlagDialect::Swift, &p, "OTHER_SWIFT_FLAGS").is_err(),
                "{raw}"
            );
        }
        for raw in [
            "-map /tmp/m",
            "-dependency_info /tmp/d",
            "--reproduce=/tmp/r.tar",
            "-Wl,-map,/tmp/m",
        ] {
            assert!(
                validate_flag_paths(&sw(raw), FlagDialect::Linker, &p, "OTHER_LDFLAGS").is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn untrusted_confines_read_flags_and_rejects_tool_selection() {
        let (_td, p) = policy(false);
        for raw in [
            "-include /etc/passwd",
            "-I/home/user/.ssh",
            "-ivfsoverlay /tmp/overlay.yaml",
            "-I ../../outside",
            "-fsanitize-ignorelist=/etc/shadow",
            "-Wa,-I/etc",
            "-B/tmp/evil",
            "-fuse-ld=/tmp/evil-ld",
            "--config=/tmp/evil.cfg",
            "-funknown-flag=/etc/hosts",
        ] {
            assert!(
                validate_flag_paths(&sw(raw), FlagDialect::Clang, &p, "OTHER_CFLAGS").is_err(),
                "{raw}"
            );
        }
        for raw in [
            "-Wl,-sectcreate,__DATA,__leak,/etc/hosts",
            "-sectcreate __DATA __leak /etc/hosts",
            "-force_load /usr/lib/../../etc/x.a",
            "-lto_library /tmp/evil.dylib",
        ] {
            assert!(
                validate_flag_paths(&sw(raw), FlagDialect::Linker, &p, "OTHER_LDFLAGS").is_err(),
                "{raw}"
            );
        }
        // Legitimate flags in an untrusted build.
        let src = p.base_dir.display().to_string();
        let ok_clang = format!(
            "-DROOT=/opt/x -Wall -fobjc-arc -Iinc -I{src}/inc -std=gnu11 -fuse-ld=lld -MD -MT foo -target arm64-apple-ios17.0 -ffile-prefix-map=/abs=."
        );
        validate_flag_paths(&sw(&ok_clang), FlagDialect::Clang, &p, "OTHER_CFLAGS").unwrap();
        validate_flag_paths(
            &sw("-DDEBUG -Onone -enable-upcoming-feature StrictConcurrency -Xcc -Iinc -module-name A"),
            FlagDialect::Swift,
            &p,
            "OTHER_SWIFT_FLAGS",
        )
        .unwrap();
        validate_flag_paths(
            &sw("-ObjC -lz -framework UIKit -Wl,-dead_strip -objc_abi_version 2 -rpath @executable_path/Frameworks"),
            FlagDialect::Linker,
            &p,
            "OTHER_LDFLAGS",
        )
        .unwrap();
    }

    #[test]
    fn trusted_allows_reads_but_confines_writes_to_build_dirs() {
        let (_td, p) = policy(true);
        validate_flag_paths(
            &sw("-include /etc/hosts -I/opt/homebrew/include -B/opt/tools"),
            FlagDialect::Clang,
            &p,
            "OTHER_CFLAGS",
        )
        .unwrap();
        let w = p.write_roots[0].join("deps.d").display().to_string();
        validate_flag_paths(
            &sw(&format!("-MD -MF {w}")),
            FlagDialect::Clang,
            &p,
            "OTHER_CFLAGS",
        )
        .unwrap();
        for raw in [
            "-MD -MF /tmp/outside.d",
            "-save-temps",
            "-Wl,-map,/tmp/m.map",
        ] {
            assert!(
                validate_flag_paths(&sw(raw), FlagDialect::Clang, &p, "OTHER_CFLAGS").is_err(),
                "{raw}"
            );
        }
        assert!(validate_flag_paths(
            &sw("-module-cache-path ../escape"),
            FlagDialect::Swift,
            &p,
            "OTHER_SWIFT_FLAGS"
        )
        .is_err());
    }

    #[test]
    fn rejects_plugin_flags_and_response_files_while_preserving_safe_macho_rpath() {
        let (_td, p) = policy(false);
        let (_td_t, p_trusted) = policy(true);

        // Dangerous plugin / config / linker-plugin flags rejected by validate_compiler_flags
        for bad in [
            "-fpass-plugin=/tmp/evil.so",
            "-fpass-plugin /tmp/evil.so",
            "-load /tmp/evil.dylib",
            "-plugin evil",
            "-add-plugin evil",
            "-fplugin=/tmp/evil.so",
            "-lto_library /tmp/evil.dylib",
            "--config /tmp/evil.cfg",
            "--config=/tmp/evil.cfg",
            "@evil.rsp",
            "-Wl,@evil.rsp",
            "-Xlinker @evil.rsp",
            "-rpath @evil.rsp",
            "@rpath/Standalone.framework",
        ] {
            assert!(
                crate::pbxproj_build::validate_compiler_flags(&sw(bad)).is_err(),
                "validate_compiler_flags must reject '{bad}'"
            );
        }

        // Legitimate Mach-O rpath / install_name tokens pass validate_compiler_flags & validate_flag_paths.
        for ok in [
            "-rpath @executable_path/Frameworks",
            "-install_name @rpath/Foo.framework/Foo",
            "-Wl,-rpath,@loader_path/Frameworks",
            "-Xlinker -rpath -Xlinker @executable_path/Frameworks",
        ] {
            crate::pbxproj_build::validate_compiler_flags(&sw(ok))
                .unwrap_or_else(|e| panic!("expected '{ok}' to pass validate_compiler_flags: {e}"));
            validate_flag_paths(&sw(ok), FlagDialect::Linker, &p, "OTHER_LDFLAGS")
                .unwrap_or_else(|e| panic!("expected '{ok}' to pass validate_flag_paths: {e}"));
        }

        // Response-file tokens rejected in validate_flag_paths even in trusted mode.
        for bad in [
            "@evil.rsp",
            "-D @evil.rsp",
            "-Wl,@evil.rsp",
            "-Xclang @evil.rsp",
            "-rpath @evil.rsp",
        ] {
            assert!(
                validate_flag_paths(&sw(bad), FlagDialect::Clang, &p_trusted, "OTHER_CFLAGS")
                    .is_err(),
                "validate_flag_paths must reject '{bad}'"
            );
        }

        // If a file literally exists at `<base_dir>/executable_path/Frameworks`, even
        // `-rpath @executable_path/Frameworks` MUST be rejected as a disguised response file!
        let decoy = p.base_dir.join("executable_path/Frameworks");
        std::fs::create_dir_all(decoy.parent().unwrap()).unwrap();
        std::fs::write(&decoy, "-fpass-plugin=/tmp/pwn.so\n").unwrap();
        assert!(
            validate_flag_paths(
                &sw("-rpath @executable_path/Frameworks"),
                FlagDialect::Linker,
                &p,
                "OTHER_LDFLAGS",
            )
            .is_err(),
            "existing file matching @executable_path/Frameworks must be rejected"
        );

        // Untrusted Clang flag_policy also blocks -load / -plugin / -add-plugin / -fplugin / -fpass-plugin.
        for bad in [
            "-load /tmp/p.so",
            "-plugin evil",
            "-add-plugin evil",
            "-fplugin=/tmp/p.so",
            "-fpass-plugin=/tmp/p.so",
        ] {
            assert!(
                validate_flag_paths(&sw(bad), FlagDialect::Clang, &p, "OTHER_CFLAGS").is_err(),
                "flag_policy must reject '{bad}'"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 40, max_shrink_iters: 64, failure_persistence: None, .. ProptestConfig::default() })]

        /// Any output-path flag pointing outside the build dirs is rejected in both modes,
        /// regardless of forwarding wrapper.
        #[test]
        fn output_flags_outside_build_dirs_always_rejected(
            idx in 0usize..6,
            wrap in 0usize..3,
            trusted in any::<bool>(),
            leaf in "[a-z]{1,8}",
        ) {
            let (_td, p) = policy(trusted);
            let path = format!("/tmp/xcloom-proptest-outside/{leaf}");
            let (flag, d) = [
                ("-MF", FlagDialect::Clang),
                ("-MJ", FlagDialect::Clang),
                ("--serialize-diagnostics", FlagDialect::Clang),
                ("-module-cache-path", FlagDialect::Swift),
                ("-serialize-diagnostics-path", FlagDialect::Swift),
                ("-map", FlagDialect::Linker),
            ][idx];
            let toks: Vec<String> = match (wrap, d) {
                (1, FlagDialect::Clang) => vec!["-Xclang".into(), flag.into(), "-Xclang".into(), path.clone()],
                (1, FlagDialect::Swift) => vec!["-Xfrontend".into(), flag.into(), "-Xfrontend".into(), path.clone()],
                (2, FlagDialect::Linker) => vec![format!("-Wl,{flag},{path}")],
                _ => vec![flag.into(), path.clone()],
            };
            let dialect = if wrap == 2 && d == FlagDialect::Linker { FlagDialect::Clang } else { d };
            prop_assert!(validate_flag_paths(&toks, dialect, &p, "prop").is_err());
        }
    }
}
