//! Editor BSP / SourceKit-LSP configuration generator (`xcloom lsp`).
//!
//! Emits a real BSP 2.0 `buildServer.json` pointing `sourcekit-lsp` at `<xcloom> bsp --root <repo>`
//! and Direct Engine's real `Index.noindex/DataStore` path, plus a clean `.sourcekit-lsp/config.json`
//! without broken `swiftPM.swiftSDK` Apple triples.

use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::{is_cargo_test_process, XCLoomRepoConfig};
use xcloom_direct::BspServer;
use xcloom_worker::discover_xcode_target;

use super::{
    ensure_no_symlink_file_target, has_explicit_xcode_container, read_regular_file_no_symlinks,
    write_regular_file_no_symlinks,
};

const BSP_BINARY_NAME: &str = "xcloom";
/// Directories present in macOS/Unix LaunchServices default GUI `PATH` (Cursor, VS Code, Zed
/// launched from Finder/Dock do not inherit interactive zsh `PATH` like `/opt/homebrew/bin` or
/// `~/.cargo/bin`). Bare `"xcloom"` is only safe when resolved from one of these directories.
const GUI_SAFE_SYSTEM_PATH_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Resolve `argv[0]` for `buildServer.json`:
/// - Uses canonicalized `std::env::current_exe()` so GUI editors (Cursor, VS Code, Zed) that do
///   not inherit interactive shell `PATH` never fail with `ENOENT`.
/// - Respects bare `"xcloom"` only when `PATH` resolves `"xcloom"` to the exact same binary inside
///   a GUI-safe system directory (or when `current_exe()` cannot be determined / inside a Cargo
///   unit-test harness binary where `current_exe()` is `target/debug/deps/xcloom-<hash>`).
pub(crate) fn resolve_bsp_argv0() -> String {
    if is_cargo_test_process() {
        return BSP_BINARY_NAME.to_string();
    }
    let exe = std::env::current_exe().ok();
    let path_var = std::env::var_os("PATH");
    resolve_bsp_argv0_with(
        exe.as_deref(),
        path_var.as_deref(),
        GUI_SAFE_SYSTEM_PATH_DIRS,
    )
}

fn resolve_bsp_argv0_with(
    exe: Option<&Path>,
    path_var: Option<&OsStr>,
    gui_safe_dirs: &[&str],
) -> String {
    let Some(raw_exe) = exe else {
        return BSP_BINARY_NAME.to_string();
    };
    let canonical_exe: PathBuf =
        fs::canonicalize(raw_exe).unwrap_or_else(|_| raw_exe.to_path_buf());
    if let Some(pv) = path_var {
        for dir in std::env::split_paths(pv) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(BSP_BINARY_NAME);
            if !cand.is_file() {
                continue;
            }
            let dir_str = dir.to_string_lossy();
            let in_gui_safe_dir = gui_safe_dirs.iter().any(|safe| dir_str == *safe);
            if in_gui_safe_dir
                && fs::canonicalize(&cand).ok().as_deref() == Some(canonical_exe.as_path())
            {
                return BSP_BINARY_NAME.to_string();
            }
            break;
        }
    }
    canonical_exe.to_string_lossy().into_owned()
}

/// Return `true` when an existing `buildServer.json` body belongs to XCLoom (either the new
/// `"name": "xcloom"` / `"argv": ["<path>/xcloom", "bsp", ...]` format or XCLoom's legacy stub).
fn is_xcloom_build_server_json(raw: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    if val
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|n| n.trim().to_ascii_lowercase().starts_with("xcloom"))
    {
        return true;
    }
    if val
        .get("argv")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().filter_map(Value::as_str).any(|tok| {
                let file_name = Path::new(tok)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(tok);
                file_name.eq_ignore_ascii_case("xcloom")
                    || file_name.eq_ignore_ascii_case("xcloom.exe")
            })
        })
    {
        return true;
    }
    false
}

/// Generate (and optionally write) `buildServer.json` + `.sourcekit-lsp/config.json`.
///
/// Refuses to overwrite an existing non-XCLoom `buildServer.json` unless `force` is `true`.
pub fn generate_lsp_configs(repo: &Path, write_files: bool) -> Result<Value> {
    generate_lsp_configs_with_options(repo, write_files, false)
}

/// Generate (and optionally write) `buildServer.json` + `.sourcekit-lsp/config.json` with explicit
/// `--force` control over replacing a non-XCLoom `buildServer.json`.
pub fn generate_lsp_configs_with_options(
    repo: &Path,
    write_files: bool,
    force: bool,
) -> Result<Value> {
    let repo_real = crate::project_detect::resolve_repo_dir(repo)?;
    let vcfg = XCLoomRepoConfig::load_optional(&repo_real)?.unwrap_or_default();
    // A buildServer.json for a directory with no project points sourcekit-lsp at nothing.
    crate::project_detect::require_local_project(&repo_real, Some(&vcfg), "lsp")?;
    let bs_path = ensure_no_symlink_file_target(&repo_real, &["buildServer.json"])?;
    let sk_path = ensure_no_symlink_file_target(&repo_real, &[".sourcekit-lsp", "config.json"])?;

    let mut workspace = vcfg.workspace.clone();
    let mut project = vcfg.project.clone();
    let mut scheme = vcfg.scheme.clone();
    if workspace.is_empty()
        && project.is_empty()
        && has_explicit_xcode_container(&repo_real)
        && let Ok((ca, sc)) = discover_xcode_target(&repo_real, &scheme)
    {
        if scheme.is_empty() {
            scheme = sc;
        }
        if ca.len() == 2 && ca[0] == "-workspace" {
            workspace = ca[1].clone();
        } else if ca.len() == 2 && ca[0] == "-project" {
            project = ca[1].clone();
        }
    }

    let has_xcode_or_ios_container = !workspace.is_empty()
        || !project.is_empty()
        || repo_real.join("project.yml").is_file()
        || repo_real.join("Project.swift").is_file()
        || repo_real.join("ios").is_dir();
    let prefer_macos = vcfg.platform.eq_ignore_ascii_case("macos")
        || (!has_xcode_or_ios_container && !vcfg.platform.eq_ignore_ascii_case("ios"));
    let (sdk_path, target_triple) = resolve_sdk_and_triple_for_target(prefer_macos);

    // Derive the exact Index.noindex/DataStore path from Direct Engine's BSP server so
    // `buildServer.json` and `xcloom bsp` always point at the same index store.
    let bsp = BspServer::new(&repo_real);
    let index_store = bsp.index_store_path().to_path_buf();
    let repo_real_str = repo_real.to_string_lossy().into_owned();
    let bsp_argv0 = resolve_bsp_argv0();

    let build_server_json = json!({
        "name": "xcloom",
        "version": env!("CARGO_PKG_VERSION"),
        "bspVersion": "2.0.0",
        "argv": [bsp_argv0, "bsp", "--root", repo_real_str],
        "languages": ["swift", "objective-c", "objective-cpp", "c", "cpp"],
        "indexStorePath": index_store,
    });

    // Never emit `swiftPM.swiftSDK` with an Apple target triple: SourceKit-LSP treats `swiftSDK`
    // as an installed Swift SDK artifact bundle ID, which breaks VS Code / Cursor diagnostics.
    let sourcekit_cfg = json!({
        "backgroundIndexing": true,
        "defaultWorkspaceType": "buildServer",
    });

    let mut replaced_existing = false;
    if write_files {
        if let Some(existing_raw) =
            read_regular_file_no_symlinks(&repo_real, &["buildServer.json"])?
            && !existing_raw.trim().is_empty()
            && !is_xcloom_build_server_json(&existing_raw)
        {
            if !force {
                let existing_name = serde_json::from_str::<Value>(&existing_raw)
                    .ok()
                    .and_then(|v| v.get("name").and_then(Value::as_str).map(String::from))
                    .unwrap_or_else(|| "unknown".to_string());
                bail!(
                        "refusing to overwrite existing non-XCLoom buildServer.json (name: '{existing_name}'); back it up or pass --force to replace it"
                    );
            }
            replaced_existing = true;
        }
        write_regular_file_no_symlinks(
            &repo_real,
            &["buildServer.json"],
            &(serde_json::to_string_pretty(&build_server_json)? + "\n"),
        )?;
        write_regular_file_no_symlinks(
            &repo_real,
            &[".sourcekit-lsp", "config.json"],
            &(serde_json::to_string_pretty(&sourcekit_cfg)? + "\n"),
        )?;
    }

    Ok(json!({
        "written": write_files,
        "replaced_existing": replaced_existing,
        "build_server_path": bs_path,
        "sourcekit_config_path": sk_path,
        "scheme": scheme,
        "sdk_path": sdk_path,
        "target_triple": target_triple,
        "buildServer": build_server_json,
        "sourcekitLsp": sourcekit_cfg,
    }))
}

pub fn run_lsp_cmd(repo: &Path, write_files: bool, force: bool, as_json: bool) -> Result<()> {
    let res = generate_lsp_configs_with_options(repo, write_files, force)?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&res)?);
    } else if write_files {
        println!(
            "xcloom lsp: wrote {} and {}",
            res["build_server_path"]
                .as_str()
                .unwrap_or("buildServer.json"),
            res["sourcekit_config_path"]
                .as_str()
                .unwrap_or(".sourcekit-lsp/config.json")
        );
    } else {
        crate::emit_json_line(serde_json::to_string_pretty(&res)?);
    }
    Ok(())
}

pub fn resolve_sdk_and_triple_for_target(prefer_macos: bool) -> (String, String) {
    let arch = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "x86_64"
    };
    if std::env::consts::OS == "macos" {
        let sdk_order: &[&str] = if prefer_macos {
            &["macosx", "iphonesimulator", "iphoneos"]
        } else {
            &["iphonesimulator", "iphoneos", "macosx"]
        };
        for sdk_name in sdk_order {
            if let Ok(out) = Command::new("/usr/bin/xcrun")
                .args(["--sdk", sdk_name, "--show-sdk-path"])
                .output()
                && out.status.success()
            {
                let sdk_p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !sdk_p.is_empty() {
                    let dep = read_sdk_default_deployment_target(Path::new(&sdk_p));
                    let triple = match *sdk_name {
                        "macosx" => {
                            let v = dep.unwrap_or_else(|| "15.0".to_string());
                            format!("{arch}-apple-macosx{v}")
                        }
                        "iphonesimulator" => {
                            let v = dep.unwrap_or_else(|| "18.0".to_string());
                            format!("{arch}-apple-ios{v}-simulator")
                        }
                        _ => {
                            let v = dep.unwrap_or_else(|| "18.0".to_string());
                            format!("arm64-apple-ios{v}")
                        }
                    };
                    return (sdk_p, triple);
                }
            }
        }
        let fallback_triple = if prefer_macos {
            format!("{arch}-apple-macosx15.0")
        } else {
            format!("{arch}-apple-ios18.0-simulator")
        };
        return (String::new(), fallback_triple);
    }
    for cand in ["/opt/apple/iPhoneOS.sdk", "/opt/apple/sdks/iPhoneOS.sdk"] {
        if Path::new(cand).is_dir() {
            let v = read_sdk_default_deployment_target(Path::new(cand))
                .unwrap_or_else(|| "18.0".to_string());
            return (cand.to_string(), format!("arm64-apple-ios{v}"));
        }
    }
    (String::new(), "arm64-apple-ios18.0".to_string())
}

fn read_sdk_default_deployment_target(sdk_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(sdk_dir.join("SDKSettings.json")).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("DefaultDeploymentTarget")
        .or_else(|| val.get("Version"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_major_minor_ver)
}

fn normalize_major_minor_ver(v: &str) -> String {
    let mut parts = v.split('.');
    let major = parts.next().unwrap_or("15");
    let minor = parts.next().unwrap_or("0");
    format!("{major}.{minor}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsp_resolve_bsp_argv0_uses_canonical_exe_for_gui_editors() {
        let td = tempfile::tempdir().unwrap();
        let homebrew_bin = td.path().join("opt/homebrew/bin");
        let sys_bin = td.path().join("usr/bin");
        fs::create_dir_all(&homebrew_bin).unwrap();
        fs::create_dir_all(&sys_bin).unwrap();

        let real_bin = homebrew_bin.join("xcloom");
        fs::write(&real_bin, b"bin").unwrap();
        let canon_real = fs::canonicalize(&real_bin).unwrap();

        // 1. Missing current_exe falls back to bare "xcloom".
        assert_eq!(
            resolve_bsp_argv0_with(None, None, GUI_SAFE_SYSTEM_PATH_DIRS),
            "xcloom"
        );

        // 2. Non-GUI-safe PATH dir (e.g. Homebrew / Cargo bin) writes canonical absolute path
        //    so GUI editors without interactive shell PATH never hit ENOENT.
        let hb_path = std::env::join_paths([&homebrew_bin]).unwrap();
        assert_eq!(
            resolve_bsp_argv0_with(
                Some(&real_bin),
                Some(hb_path.as_os_str()),
                GUI_SAFE_SYSTEM_PATH_DIRS
            ),
            canon_real.to_string_lossy()
        );

        // 3. Empty PATH writes canonical absolute path.
        assert_eq!(
            resolve_bsp_argv0_with(
                Some(&real_bin),
                Some(OsStr::new("")),
                GUI_SAFE_SYSTEM_PATH_DIRS
            ),
            canon_real.to_string_lossy()
        );

        // 4. Symlinked exe resolves to canonical path.
        #[cfg(unix)]
        {
            let link_dir = td.path().join("links");
            fs::create_dir_all(&link_dir).unwrap();
            let link_bin = link_dir.join("xcloom");
            std::os::unix::fs::symlink(&real_bin, &link_bin).unwrap();
            assert_eq!(
                resolve_bsp_argv0_with(Some(&link_bin), None, GUI_SAFE_SYSTEM_PATH_DIRS),
                canon_real.to_string_lossy()
            );
        }

        // 5. Bare "xcloom" is returned ONLY when first PATH match is in a GUI-safe system dir
        //    AND resolves to the exact same canonical binary.
        let sys_exe = sys_bin.join("xcloom");
        fs::write(&sys_exe, b"sysbin").unwrap();
        let canon_sys = fs::canonicalize(&sys_exe).unwrap();
        let sys_dir_str = sys_bin.to_string_lossy().into_owned();
        let sys_path = std::env::join_paths([&sys_bin]).unwrap();
        assert_eq!(
            resolve_bsp_argv0_with(
                Some(&sys_exe),
                Some(sys_path.as_os_str()),
                &[sys_dir_str.as_str()]
            ),
            "xcloom"
        );

        // 6. If a different binary shadows `xcloom` earlier on PATH, write canonical absolute path.
        let shadowed_path = std::env::join_paths([&homebrew_bin, &sys_bin]).unwrap();
        assert_eq!(
            resolve_bsp_argv0_with(
                Some(&sys_exe),
                Some(shadowed_path.as_os_str()),
                &[sys_dir_str.as_str()]
            ),
            canon_sys.to_string_lossy()
        );

        // 7. Existing XCLoom buildServer.json with absolute argv[0] is still recognized as XCLoom.
        let abs_json = json!({
            "name": "custom",
            "argv": [canon_real.to_string_lossy(), "bsp", "--root", "/tmp/app"]
        })
        .to_string();
        assert!(is_xcloom_build_server_json(&abs_json));
    }

    #[test]
    fn lsp_build_server_json_aligns_index_store_with_direct_engine_derived_data() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("AlignedApp");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
        let canon = fs::canonicalize(&repo).unwrap();
        let expected_repo_id = xcloom_core::config::repo_id_for_dir(&canon);

        let res = generate_lsp_configs(&repo, true).unwrap();
        let idx = res["buildServer"]["indexStorePath"].as_str().unwrap();
        assert!(
            idx.ends_with("Index.noindex/DataStore"),
            "expected Index.noindex/DataStore suffix, got {idx}"
        );
        // Either XCLOOM_LOCAL_DERIVED_DATA_DIR/direct-build or <cache_root>/derived-data/<repo_id>/direct-build.
        assert!(
            idx.contains(&format!("derived-data/{expected_repo_id}/direct-build/"))
                || std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
                    .ok()
                    .is_some_and(|dd| !dd.trim().is_empty() && idx.contains("direct-build/")),
            "expected Direct Engine derived-data path in indexStorePath, got {idx}"
        );
    }

    #[test]
    fn lsp_without_project_fails_and_writes_nothing() {
        let td = tempfile::tempdir().unwrap();
        for write in [true, false] {
            let err = run_lsp_cmd(td.path(), write, false, false).unwrap_err();
            assert_eq!(crate::output::error_code(&err), "project_not_found");
            assert_eq!(crate::output::error_exit_code(&err), 1);
            let msg = crate::output::render_error_message(&err);
            assert!(
                msg.starts_with("no Xcode project, workspace, Package.swift or project.yml in "),
                "{msg}"
            );
            assert!(msg.contains("xcloom lsp --repo path/to/App"), "{msg}");
        }
        let left: Vec<_> = fs::read_dir(td.path()).unwrap().collect();
        assert!(
            left.is_empty(),
            "lsp wrote into a directory with no project: {left:?}"
        );
    }
}
