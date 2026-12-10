use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{is_ignored_workspace_dir, repo_id_for_dir, XCLoomRepoConfig};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_worker::discover_xcode_target;

use super::{has_explicit_xcode_container, is_non_symlink_dir};

pub fn infer_swift_module_name(
    repo_real: &Path,
    explicit_scheme: &str,
    built_app_dir: Option<&Path>,
    swift_file: Option<&Path>,
) -> String {
    let sanitize = |s: &str| -> String {
        let out: String = s
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if out.is_empty() {
            "App".to_string()
        } else if out.chars().next().unwrap().is_ascii_digit() {
            format!("_{out}")
        } else {
            out
        }
    };

    if !explicit_scheme.trim().is_empty() {
        return sanitize(explicit_scheme);
    }

    // In multi-target SwiftPM packages (`Sources/<TargetName>/Foo.swift`), `<TargetName>` is the exact module!
    if repo_real.join("Package.swift").is_file() {
        if let Some(sf) = swift_file
            && let Ok(rel) = sf.strip_prefix(repo_real)
        {
            let comps: Vec<String> = rel
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            if comps.len() >= 3 && comps[0] == "Sources" {
                return sanitize(&comps[1]);
            }
        }
        if let Some(spm_mod) = parse_package_swift_primary_module(&repo_real.join("Package.swift"))
        {
            return sanitize(&spm_mod);
        }
    }

    if let Some(app_d) = built_app_dir {
        let info_p = if app_d.join("Info.plist").is_file() {
            app_d.join("Info.plist")
        } else {
            app_d.join("Contents").join("Info.plist")
        };
        if let Ok((pl, _)) = read_plist_preserving_format(&info_p)
            && let Some(exec) = pl.get("CFBundleExecutable").and_then(|v| v.as_string())
            && !exec.trim().is_empty()
        {
            return sanitize(exec);
        }
    }

    if let Ok(Some(vcfg)) = XCLoomRepoConfig::load_optional(repo_real)
        && !vcfg.scheme.trim().is_empty()
    {
        return sanitize(&vcfg.scheme);
    }

    if has_explicit_xcode_container(repo_real)
        && let Ok((_, sc)) = discover_xcode_target(repo_real, "")
        && !sc.trim().is_empty()
    {
        return sanitize(&sc);
    }

    repo_real
        .file_name()
        .and_then(|s| s.to_str())
        .map(sanitize)
        .unwrap_or_else(|| "App".to_string())
}

fn parse_package_swift_primary_module(pkg_swift: &Path) -> Option<String> {
    let raw = fs::read_to_string(pkg_swift).ok()?;
    for marker in [".executableTarget(", ".target(", "Package("] {
        let mut search = raw.as_str();
        while let Some(pos) = search.find(marker) {
            let after = &search[pos + marker.len()..];
            if let Some(npos) = after.find("name:") {
                let tail = &after[npos + 5..];
                if let Some(q1) = tail.find('"') {
                    let rest = &tail[q1 + 1..];
                    if let Some(q2) = rest.find('"') {
                        let name = rest[..q2].trim();
                        if !name.is_empty() {
                            return Some(name.to_string());
                        }
                    }
                }
            }
            search = after;
        }
    }
    None
}

pub(super) fn discover_swift_search_flags(
    repo_real: &Path,
    products_subdir: &str,
    built_products_dir: Option<&Path>,
) -> (Vec<String>, bool) {
    let mut flags: Vec<String> = Vec::new();
    let mut all_inside_repo = true;
    let repo_canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());

    // A directory inside the repository is passed to the compiler by its real path. SwiftPM
    // reaches its products through a symlink (`.build/debug` points at `<triple>/debug` or at
    // `out/Products/Debug`), and `validate_extra_swift_flags` rejects a search path that has a
    // symlink in it. A link that resolves outside the repository is dropped here.
    let mut push_inc = |dir: PathBuf, framework_too: bool, inside_repo: bool| {
        let dir = if inside_repo {
            match fs::canonicalize(&dir) {
                Ok(real) if real.starts_with(&repo_canon) && real.is_dir() => real,
                _ => return,
            }
        } else if is_non_symlink_dir(&dir) {
            dir
        } else {
            return;
        };
        let s = dir.to_string_lossy().into_owned();
        if flags.chunks(2).any(|pair| pair[0] == "-I" && pair[1] == s) {
            return;
        }
        flags.push("-I".to_string());
        flags.push(s.clone());
        if framework_too {
            flags.push("-F".to_string());
            flags.push(s);
        }
        if !inside_repo {
            all_inside_repo = false;
        }
    };

    // 0. The directory of the app the initial build returned. It is not always
    //    `Build/Products`: products reused from another worktree live beside it.
    if let Some(dir) = built_products_dir {
        let inside = fs::canonicalize(dir)
            .map(|d| d.starts_with(&repo_canon))
            .unwrap_or(false);
        push_inc(dir.to_path_buf(), true, inside);
        push_inc(dir.join("PackageFrameworks"), true, inside);
    }

    // 1. SwiftPM `.build` module directories inside `repo_real`
    let spm_build = repo_real.join(".build");
    if is_non_symlink_dir(&spm_build) {
        push_inc(spm_build.join("debug").join("Modules"), false, true);
        push_inc(spm_build.join("debug"), true, true);
        if let Ok(entries) = fs::read_dir(&spm_build) {
            let mut triples: Vec<PathBuf> = entries.flatten().map(|ent| ent.path()).collect();
            triples.sort();
            for p in triples {
                if is_non_symlink_dir(&p) && p.join("debug").join("Modules").is_dir() {
                    push_inc(p.join("debug").join("Modules"), false, true);
                }
            }
        }
    }

    // 2. Xcode DerivedData `Build/Products/<Configuration>[-<platform>]` module & framework
    //    directories for the actual dev target (macOS / simulator / physical device).
    let prod_sub = products_subdir;
    let repo_dd = repo_real
        .join("build")
        .join("DerivedData")
        .join("Build")
        .join("Products")
        .join(prod_sub);
    push_inc(repo_dd.clone(), true, true);
    push_inc(repo_dd.join("PackageFrameworks"), true, true);

    let repo_id = repo_id_for_dir(repo_real);
    for sub in ["derived-data", "local-dd"] {
        let ext_dd = xcloom_core::cache_root::cache_root()
            .join(sub)
            .join(&repo_id)
            .join("Build")
            .join("Products")
            .join(prod_sub);
        push_inc(ext_dd.clone(), true, false);
        push_inc(ext_dd.join("PackageFrameworks"), true, false);
    }

    let safe = all_search_safe(all_inside_repo, &flags);
    (flags, safe)
}

pub(super) fn all_search_safe(all_inside_repo: bool, flags: &[String]) -> bool {
    flags.is_empty() || all_inside_repo
}

/// Whether `path` is a watchable C-1 resource hot-routing file (inside `*.xcassets/`,
/// `.xcstrings`, or `.lproj/*.strings[dict]`).
pub(crate) fn is_watchable_resource_path(path: &Path) -> bool {
    let in_xcassets = path.parent().is_some_and(|dir| {
        dir.components().any(|c| {
            c.as_os_str().to_str().is_some_and(|n| {
                n.len() > ".xcassets".len() && n.to_ascii_lowercase().ends_with(".xcassets")
            })
        })
    });
    if in_xcassets {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if ext.eq_ignore_ascii_case("xcstrings") {
        return true;
    }
    if ext.eq_ignore_ascii_case("strings") || ext.eq_ignore_ascii_case("stringsdict") {
        return path
            .parent()
            .and_then(|dir| dir.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.len() > ".lproj".len() && n.to_ascii_lowercase().ends_with(".lproj")
            });
    }
    false
}

pub(super) fn snapshot_xcstrings_bytes(
    repo_root: &Path,
    digests: &BTreeMap<PathBuf, [u8; 32]>,
) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for p in digests.keys() {
        if p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcstrings"))
            && let Ok(bytes) = xcloom_core::fs_safe::read_bounded_regular_bytes(
                p,
                16 * 1024 * 1024,
                Some(repo_root),
            )
        {
            out.insert(p.clone(), bytes);
        }
    }
    out
}

pub(super) fn snapshot_source_digests(root: &Path) -> BTreeMap<PathBuf, [u8; 32]> {
    let mut map = BTreeMap::new();
    walk_watchable_files(root, &mut map);
    map
}

fn walk_watchable_files(dir: &Path, out: &mut BTreeMap<PathBuf, [u8; 32]>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name();
        let ns = name.to_string_lossy();
        if is_ignored_workspace_dir(ns.as_ref()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_watchable_files(&p, out);
        } else if meta.is_file() {
            let is_swift = p.extension().and_then(|x| x.to_str()) == Some("swift");
            if (is_swift || is_watchable_resource_path(&p))
                && meta.len() <= 16 * 1024 * 1024
                && let Ok(bytes) = fs::read(&p)
            {
                out.insert(p, Sha256::digest(&bytes).into());
            }
        }
    }
}

pub(super) fn collect_repo_xcassets(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_xcassets_inner(dir, &mut out);
    out
}

fn collect_xcassets_inner(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let ns = e.file_name().to_string_lossy().into_owned();
        if p.extension().and_then(|s| s.to_str()) == Some("xcassets") && p.is_dir() {
            out.push(p);
        } else if is_ignored_workspace_dir(ns.as_str()) {
            continue;
        } else if p.is_dir() {
            collect_xcassets_inner(&p, out);
        }
    }
}
