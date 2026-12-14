use crate::canvas_cli::confine_mcp_out_dir;
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::toolchain::{
    developer_dir_from_env, discover_installed_xcodes, parse_swift_compiler_version,
    probe_metal_toolchain, probe_metal_toolchain_with, resolve_xcode_install_with_overrides,
    SdkManifest, ToolchainSelectionPolicy, XcodeInstall, METAL_TOOLCHAIN_INSTALL_HINT,
};
#[cfg(feature = "linux-cross")]
use xcloom_linux::probe_linux_apple_toolchain_with_hints;

pub const DEFAULT_LINUX_SWIFT_VERSION: &str = "6.4.2";

#[derive(Subcommand, Debug, Clone)]
pub enum ToolchainSub {
    /// Show installed Xcode versions, which one a build would use, Swift/SDK compatibility, and Linux toolchain readiness
    Status {
        #[arg(
            long,
            help = "Optional repository directory to inspect `.xcode-version` and `.xcloom.json`"
        )]
        repo: Option<PathBuf>,
        #[arg(
            long,
            help = "Optional explicit Apple SDK path (`iPhoneOS.sdk` or `MacOSX.sdk`) to probe"
        )]
        sdk: Option<PathBuf>,
        #[arg(
            long,
            help = "Optional explicit Xcode version constraint (e.g. 26.4, 27.1)"
        )]
        xcode: Option<String>,
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = "Also report the Xcode picked under this policy and probe its SDK: development or release-app-store"
        )]
        policy: String,
        #[arg(long, help = "Print the full report as JSON")]
        json: bool,
    },
    /// Print a shell script that installs the Swift toolchain and linker needed to build iOS apps on Linux (no root needed)
    SetupScript {
        #[arg(
            long,
            default_value = "auto",
            help = "Target Linux CPU architecture: auto, x86_64, or aarch64"
        )]
        arch: String,
        #[arg(
            long = "swift-version",
            default_value = DEFAULT_LINUX_SWIFT_VERSION,
            help = "Official swift.org release version (e.g. 6.4.2, 6.2)"
        )]
        swift_version: String,
        #[arg(
            long,
            default_value = "$HOME/.local/share/xcloom/linux-toolchain",
            help = "User-space installation prefix directory"
        )]
        prefix: String,
        #[arg(
            long,
            help = "Write executable setup script to this file instead of stdout"
        )]
        out: Option<PathBuf>,
        #[arg(long, help = "Print the script and its settings as JSON")]
        json: bool,
    },
    /// Print a Dockerfile for a Linux image that can build iOS apps with xcloom
    Dockerfile {
        #[arg(
            long = "swift-version",
            default_value = DEFAULT_LINUX_SWIFT_VERSION,
            help = "Official Swift Docker base image tag version (e.g. 6.4.2, 6.2)"
        )]
        swift_version: String,
        #[arg(long, help = "Write Dockerfile to this path instead of stdout")]
        out: Option<PathBuf>,
        #[arg(long, help = "Print the Dockerfile and its settings as JSON")]
        json: bool,
    },
}

fn read_dot_xcode_version(repo_dir: &Path) -> Option<String> {
    let p = repo_dir.join(".xcode-version");
    let meta = fs::symlink_metadata(&p).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let raw = fs::read_to_string(&p).ok()?;
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
}

fn format_xcode_install_json(xc: &XcodeInstall) -> Value {
    let app_name = xc
        .app_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("Xcode")
        .to_string();
    json!({
        "display_name": app_name,
        "version": xc.short_version,
        "build_version": xc.product_build_version,
        "dt_xcode": xc.dt_xcode,
        "is_beta": xc.is_beta,
        "is_clt_only": xc.is_clt_only,
        "channel": if xc.is_beta { "Beta" } else { "Release" },
        "app_path": xc.app_path,
        "developer_dir": xc.developer_dir,
    })
}

/// Resolve `<developer_dir>/<rel>` to a regular file and accept it only when its canonical path
/// stays inside the canonical developer directory. Xcode ships `swiftc` as a symlink to
/// `swift-frontend`, so symlinks are followed rather than rejected. The returned path is the
/// uncanonicalized one because `swift-frontend` picks its driver mode from `argv[0]`.
fn swiftc_inside_developer_dir(developer_dir: &Path, rel: &str) -> Option<PathBuf> {
    let canon_dev = fs::canonicalize(developer_dir).ok()?;
    let path = developer_dir.join(rel);
    let canon = fs::canonicalize(&path).ok()?;
    (canon.starts_with(&canon_dev) && canon.is_file()).then_some(path)
}

fn run_swiftc_version_cached(bin: &Path) -> Option<String> {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant, SystemTime};

    const CACHE_TTL: Duration = Duration::from_secs(10);
    const CACHE_MAX_ENTRIES: usize = 64;
    type Key = (PathBuf, Option<SystemTime>, u64, Option<OsString>);
    type Val = (Instant, Option<String>);
    static CACHE: OnceLock<Mutex<HashMap<Key, Val>>> = OnceLock::new();

    let dev_dir = std::env::var_os("DEVELOPER_DIR");
    let key = fs::metadata(bin)
        .ok()
        .map(|m| (bin.to_path_buf(), m.modified().ok(), m.len(), dev_dir));
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(ref k) = key
        && let Ok(guard) = cache.lock()
        && let Some((at, hit)) = guard.get(k)
        && at.elapsed() < CACHE_TTL
    {
        return hit.clone();
    }

    let parsed = Command::new(bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            parse_swift_compiler_version(&text)
                .ok()
                .map(|v| v.to_string())
        });

    if let Some(k) = key
        && let Ok(mut guard) = cache.lock()
    {
        if guard.len() >= CACHE_MAX_ENTRIES {
            guard.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if guard.len() >= CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(k, (Instant::now(), parsed.clone()));
    }
    parsed
}

fn detect_host_swift_version_string(resolved_xc: Option<&XcodeInstall>) -> Option<String> {
    if let Some(xc) = resolved_xc.filter(|x| x.is_trusted_system_install()) {
        for cand_rel in [
            "Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc",
            "usr/bin/swiftc",
        ] {
            if let Some(tc_swiftc) = swiftc_inside_developer_dir(&xc.developer_dir, cand_rel)
                && let Some(ver) = run_swiftc_version_cached(&tc_swiftc)
            {
                return Some(ver);
            }
        }
    }
    for cand in ["/usr/bin/swiftc", "swiftc"] {
        let p = Path::new(cand);
        if cand.starts_with('/') && !p.is_file() {
            continue;
        }
        if let Some(ver) = run_swiftc_version_cached(p) {
            return Some(ver);
        }
    }
    None
}

fn parse_policy_choice(raw: Option<&str>) -> Result<Option<ToolchainSelectionPolicy>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s.to_ascii_lowercase().as_str() {
        "development" | "dev" | "build" => Ok(Some(ToolchainSelectionPolicy::Development)),
        "release-app-store" | "release_app_store" | "release" | "app-store" | "testflight" | "archive" => {
            Ok(Some(ToolchainSelectionPolicy::ReleaseAppStore))
        }
        other => bail!(
            "unsupported toolchain selection policy '{other}' (expected development or release-app-store)"
        ),
    }
}

/// `DEVELOPER_DIR` applies only on the real host path: explicit test/MCP overrides
/// (`apps_dir_override`, `developer_dir_override`) keep governance hermetic.
fn host_developer_dir(
    apps_dir_override: Option<&Path>,
    developer_dir_override: Option<&Path>,
    env_developer_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    if apps_dir_override.is_some() || developer_dir_override.is_some() {
        return None;
    }
    env_developer_dir
}

/// Shared version-governance & SDK compatibility inspector used by both `xcloom doctor` and `xcloom toolchain status`.
pub fn collect_version_governance(
    repo_dir: Option<&Path>,
    apps_dir_override: Option<&Path>,
    developer_dir_override: Option<&Path>,
    sdk_override: Option<&Path>,
    host_swift_override: Option<&str>,
) -> Value {
    collect_version_governance_with_req(
        repo_dir,
        apps_dir_override,
        developer_dir_override,
        sdk_override,
        host_swift_override,
        None,
        None,
    )
}

pub fn collect_version_governance_with_req(
    repo_dir: Option<&Path>,
    apps_dir_override: Option<&Path>,
    developer_dir_override: Option<&Path>,
    sdk_override: Option<&Path>,
    host_swift_override: Option<&str>,
    explicit_xcode_req: Option<&str>,
    explicit_policy: Option<ToolchainSelectionPolicy>,
) -> Value {
    let dot_xcode_version = repo_dir.and_then(read_dot_xcode_version);
    let repo_cfg = repo_dir.and_then(|r| XCLoomRepoConfig::load_optional(r).ok().flatten());
    let repo_cfg_xcode = repo_cfg
        .as_ref()
        .and_then(|c| c.xcode_version.clone())
        .filter(|s| !s.trim().is_empty());
    let repo_min_target = repo_cfg
        .as_ref()
        .and_then(|c| c.minimum_deployment_target.clone())
        .filter(|s| !s.trim().is_empty());

    let explicit_req_clean = explicit_xcode_req.map(str::trim).filter(|s| !s.is_empty());
    let effective_lock = explicit_req_clean
        .map(String::from)
        .or_else(|| dot_xcode_version.clone())
        .or_else(|| repo_cfg_xcode.clone());
    let lock_source = if explicit_req_clean.is_some() {
        Some("--xcode")
    } else if dot_xcode_version.is_some() {
        Some(".xcode-version")
    } else if repo_cfg_xcode.is_some() {
        Some(".xcloom.json:xcode_version")
    } else {
        None
    };

    let should_scan_xcodes = std::env::consts::OS == "macos"
        || apps_dir_override.is_some()
        || developer_dir_override.is_some();

    let apps_dir = apps_dir_override.unwrap_or_else(|| Path::new("/Applications"));
    let installed = if should_scan_xcodes {
        discover_installed_xcodes(apps_dir)
    } else {
        Vec::new()
    };
    let installed_json: Vec<Value> = installed.iter().map(format_xcode_install_json).collect();

    // On the real host (no test overrides) the user's `DEVELOPER_DIR` wins, as it does for xcrun.
    let env_developer_dir = host_developer_dir(
        apps_dir_override,
        developer_dir_override,
        developer_dir_from_env(),
    );
    let selected_developer_dir = developer_dir_override.or(env_developer_dir.as_deref());
    let enforce_system_trust = apps_dir_override.is_none() && selected_developer_dir.is_none();

    let dev_res = if should_scan_xcodes {
        resolve_xcode_install_with_overrides(
            apps_dir,
            selected_developer_dir,
            None,
            repo_dir,
            explicit_req_clean,
            ToolchainSelectionPolicy::Development,
        )
        .ok()
        .filter(|xc| !enforce_system_trust || xc.is_trusted_system_install())
    } else {
        None
    };
    let rel_res = if should_scan_xcodes {
        resolve_xcode_install_with_overrides(
            apps_dir,
            selected_developer_dir,
            None,
            repo_dir,
            explicit_req_clean,
            ToolchainSelectionPolicy::ReleaseAppStore,
        )
        .ok()
        .filter(|xc| !enforce_system_trust || xc.is_trusted_system_install())
    } else {
        None
    };

    let selected_policy_res = explicit_policy.and_then(|pol| match pol {
        ToolchainSelectionPolicy::Development => dev_res.as_ref(),
        ToolchainSelectionPolicy::ReleaseAppStore => rel_res.as_ref(),
    });

    #[cfg(feature = "linux-cross")]
    let (linux_probe_json, linux_sdk_fallback) =
        if apps_dir_override.is_some() && sdk_override.is_none() {
            (
                json!({
                    "ready": false,
                    "available": false,
                    "reason": "skipped during isolated apps_dir_override probe",
                }),
                None,
            )
        } else {
            let probe = probe_linux_apple_toolchain_with_hints(sdk_override, None);
            let sdk = probe.iphoneos_sdk_path.clone();
            (json!(probe), sdk)
        };
    #[cfg(not(feature = "linux-cross"))]
    let (linux_probe_json, linux_sdk_fallback): (Value, Option<PathBuf>) = (
        json!({
            "ready": false,
            "available": false,
            "reason": "Linux runs XCLoom's 7 non-Apple-SDK tools (car, sign, preflight, xray, symbolicate, upload-asc, cache); Apple-SDK iOS/macOS builds run on macOS or remote macOS workers",
        }),
        None,
    );

    let candidate_sdk = sdk_override
        .map(Path::to_path_buf)
        .or_else(|| {
            selected_policy_res
                .or(rel_res.as_ref())
                .or(dev_res.as_ref())
                .and_then(|xc| {
                    for plat in [
                        ApplePlatform::Ios,
                        ApplePlatform::MacOs,
                        ApplePlatform::IosSimulator,
                    ] {
                        let p = xc.sdk_dir(plat);
                        if p.is_dir() {
                            return Some(p);
                        }
                    }
                    None
                })
        })
        .or(linux_sdk_fallback);

    let host_swift = host_swift_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            if apps_dir_override.is_some() {
                None
            } else {
                detect_host_swift_version_string(rel_res.as_ref().or(dev_res.as_ref()))
            }
        });

    let mut sdk_manifest_json = Value::Null;
    let mut swift_compat_json = Value::Null;
    if let Some(ref sdk_p) = candidate_sdk
        && let Ok(manifest) = SdkManifest::load_or_probe(sdk_p)
    {
        let resolved_dep = manifest
            .resolve_deployment_target(repo_min_target.as_deref())
            .ok();
        let min_os_arg = resolved_dep
            .as_deref()
            .unwrap_or(&manifest.default_deployment_target);
        let dt_entries: serde_json::Map<String, Value> = manifest
            .dt_info_plist_entries(min_os_arg)
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        if let Some(ref hs) = host_swift {
            let hs_banner = if hs.contains("Swift") {
                hs.clone()
            } else {
                format!("Swift version {hs}")
            };
            match manifest.check_host_swift_compatibility(&hs_banner) {
                Ok(warnings) => {
                    swift_compat_json = json!({
                        "compatible": true,
                        "host_swift_version": hs,
                        "sdk_version": manifest.sdk_version,
                        "maximum_deployment_target": manifest.max_deployment_target,
                        "warnings": warnings,
                    });
                }
                Err(e) => {
                    swift_compat_json = json!({
                        "compatible": false,
                        "host_swift_version": hs,
                        "sdk_version": manifest.sdk_version,
                        "maximum_deployment_target": manifest.max_deployment_target,
                        "warning": e.to_string(),
                    });
                }
            }
        }
        sdk_manifest_json = json!({
            "sdk_path": sdk_p,
            "canonical_name": manifest.canonical_name,
            "platform": manifest.platform,
            "sdk_version": manifest.sdk_version,
            "sdk_build_version": manifest.sdk_build_version,
            "dt_xcode": manifest.dt_xcode,
            "dt_xcode_build": manifest.dt_xcode_build,
            "is_beta_sdk": manifest.xcode_is_beta,
            "default_deployment_target": manifest.default_deployment_target,
            "resolved_deployment_target": resolved_dep,
            "dt_info_plist": dt_entries,
        });
    }

    let metal_dev_dir = selected_policy_res
        .or(dev_res.as_ref())
        .or(rel_res.as_ref())
        .filter(|xc| !enforce_system_trust || xc.is_trusted_system_install())
        .map(|xc| xc.developer_dir.as_path());
    let metal_status = if apps_dir_override.is_some() || developer_dir_override.is_some() {
        probe_metal_toolchain_with(
            if should_scan_xcodes {
                "macos"
            } else {
                std::env::consts::OS
            },
            metal_dev_dir.or(developer_dir_override),
            None,
            |_| None,
        )
    } else {
        probe_metal_toolchain(metal_dev_dir)
    };

    let mut out = json!({
        "installed_xcodes": installed_json,
        "xcode_version_lock": {
            "locked": effective_lock.is_some(),
            "requirement": effective_lock,
            "source": lock_source,
            "dot_xcode_version": dot_xcode_version,
            "repo_config_xcode_version": repo_cfg_xcode,
            "minimum_deployment_target": repo_min_target,
        },
        "resolved_development_xcode": dev_res.as_ref().map(format_xcode_install_json),
        "resolved_release_xcode": rel_res.as_ref().map(format_xcode_install_json),
        "host_swift_version": host_swift,
        "sdk_manifest": sdk_manifest_json,
        "swift_sdk_compatibility": swift_compat_json,
        "metal_toolchain_installed": metal_status.installed,
        "metal_toolchain_path": metal_status.metal_path,
        "metal_toolchain_remediation": metal_status.remediation,
        "linux_toolchain": linux_probe_json,
    });
    if let Some(pol) = explicit_policy {
        let pol_name = match pol {
            ToolchainSelectionPolicy::Development => "development",
            ToolchainSelectionPolicy::ReleaseAppStore => "release-app-store",
        };
        out["selected_policy"] = json!(pol_name);
        out["resolved_policy_xcode"] = selected_policy_res
            .map(format_xcode_install_json)
            .unwrap_or(Value::Null);
    }
    out
}

fn validate_swift_version_token(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || !trimmed.bytes().next().unwrap().is_ascii_digit()
    {
        bail!(
            "invalid Swift version '{raw}' (expected semantic version token such as '6.2' or '6.1.2')"
        );
    }
    Ok(trimmed.to_string())
}

fn normalize_linux_arch_choice(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok("auto"),
        "x86_64" | "amd64" => Ok("x86_64"),
        "aarch64" | "arm64" => Ok("aarch64"),
        other => bail!(
            "unsupported Linux architecture '{other}' (expected 'auto', 'x86_64', or 'aarch64')"
        ),
    }
}

fn validate_install_prefix(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        bail!("invalid --prefix '{raw}'");
    }
    if trimmed.bytes().any(|b| {
        matches!(
            b,
            b'\0'
                | b'\n'
                | b'\r'
                | b'\''
                | b'"'
                | b'`'
                | b';'
                | b'&'
                | b'|'
                | b'<'
                | b'>'
                | b'('
                | b')'
        )
    }) {
        bail!("unsafe shell metacharacters in --prefix '{raw}'");
    }
    Ok(trimmed.to_string())
}

/// Generate an idempotent, rootless Linux cross-toolchain installer script supporting both `x86_64` and `aarch64`.
pub fn generate_linux_setup_script(
    arch: &str,
    swift_version: &str,
    prefix: &str,
) -> Result<String> {
    let arch_mode = normalize_linux_arch_choice(arch)?;
    let swift_ver = validate_swift_version_token(swift_version)?;
    let clean_prefix = validate_install_prefix(prefix)?;

    let arch_block = match arch_mode {
        "x86_64" => {
            r#"HOST_ARCH="x86_64"
LLVM_ARCH="x86_64"
SWIFT_PLATFORM_DIR="ubuntu2404"
SWIFT_PLATFORM_TAG="ubuntu24.04""#
        }
        "aarch64" => {
            r#"HOST_ARCH="aarch64"
LLVM_ARCH="aarch64"
SWIFT_PLATFORM_DIR="ubuntu2404-aarch64"
SWIFT_PLATFORM_TAG="ubuntu24.04-aarch64""#
        }
        _ => {
            r#"RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64|amd64)
    HOST_ARCH="x86_64"
    LLVM_ARCH="x86_64"
    SWIFT_PLATFORM_DIR="ubuntu2404"
    SWIFT_PLATFORM_TAG="ubuntu24.04"
    ;;
  aarch64|arm64)
    HOST_ARCH="aarch64"
    LLVM_ARCH="aarch64"
    SWIFT_PLATFORM_DIR="ubuntu2404-aarch64"
    SWIFT_PLATFORM_TAG="ubuntu24.04-aarch64"
    ;;
  *)
    echo "xcloom-toolchain: unsupported Linux CPU architecture '${RAW_ARCH}'" >&2
    exit 1
    ;;
esac"#
        }
    };

    #[cfg(feature = "linux-cross")]
    let sdk_step_line = r#"echo "  2. Extract your Xcode.xip : xcloom sdk extract-xip ./Xcode.xip --out ~/.local/share/xcloom/sdks""#;
    #[cfg(not(feature = "linux-cross"))]
    let sdk_step_line = r#"echo "  2. Place Apple SDKs       : put your Apple SDKs under ~/.local/share/xcloom/sdks""#;

    Ok(format!(
        r#"#!/usr/bin/env bash
# XCLoom v0.10 — Idempotent User-Space Linux -> Apple iOS Cross-Toolchain Installer
# Installs official swift.org Swift {swift_ver} + darwin-tools-linux-llvm ld64.lld (x86_64 & aarch64)
set -euo pipefail

SWIFT_VERSION="${{XCLOOM_SWIFT_VERSION:-{swift_ver}}}"
DARWIN_LLD_VERSION="${{XCLOOM_DARWIN_LLD_VERSION:-v1.1.0}}"
PREFIX="${{XCLOOM_TOOLCHAIN_PREFIX:-{clean_prefix}}}"

{arch_block}

STAMP_FILE="${{PREFIX}}/.xcloom-toolchain-${{SWIFT_VERSION}}-${{DARWIN_LLD_VERSION}}-${{HOST_ARCH}}.ready"
BIN_DIR="${{PREFIX}}/bin"
SWIFT_DIR="${{PREFIX}}/swift-${{SWIFT_VERSION}}"
LLVM_DIR="${{PREFIX}}/darwin-llvm-${{DARWIN_LLD_VERSION}}-${{LLVM_ARCH}}"

if [[ -f "${{STAMP_FILE}}" && -x "${{BIN_DIR}}/swiftc" && -x "${{BIN_DIR}}/clang" && -x "${{BIN_DIR}}/ld64.lld" ]]; then
  echo "xcloom-toolchain: already installed at ${{PREFIX}} (Swift ${{SWIFT_VERSION}}, ${{HOST_ARCH}})"
  echo "export PATH=\"${{BIN_DIR}}:\$PATH\""
  exit 0
fi

mkdir -p "${{BIN_DIR}}" "${{PREFIX}}/downloads"

# Every download is verified before it is unpacked. Order: explicit SHA-256
# (XCLOOM_SWIFT_SHA256 / XCLOOM_LLVM_SHA256), then the publisher's detached GPG signature when
# one exists (swift.org), otherwise the install stops. XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1 opts
# out explicitly (not recommended).
verify_download() {{
  local file="$1" sha="$2" sig_url="$3" keys_url="$4"
  if [[ -n "${{sha}}" ]]; then
    echo "${{sha}}  ${{file}}" | sha256sum -c - || {{ echo "xcloom-toolchain: SHA-256 mismatch for ${{file}}" >&2; rm -f "${{file}}"; exit 1; }}
    return 0
  fi
  if [[ -n "${{sig_url}}" ]] && command -v gpg >/dev/null 2>&1; then
    local gnupg_home
    gnupg_home="$(mktemp -d)"
    curl -fsSL --retry 3 -o "${{file}}.sig" "${{sig_url}}"
    curl -fsSL --retry 3 "${{keys_url}}" | GNUPGHOME="${{gnupg_home}}" gpg --batch --quiet --import -
    if GNUPGHOME="${{gnupg_home}}" gpg --batch --quiet --verify "${{file}}.sig" "${{file}}"; then
      rm -rf "${{gnupg_home}}" "${{file}}.sig"
      return 0
    fi
    rm -rf "${{gnupg_home}}" "${{file}}.sig" "${{file}}"
    echo "xcloom-toolchain: GPG signature verification FAILED for ${{file}}" >&2
    exit 1
  fi
  if [[ "${{XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS:-0}}" == "1" ]]; then
    echo "xcloom-toolchain: WARNING: installing ${{file}} WITHOUT verification (XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1)" >&2
    return 0
  fi
  rm -f "${{file}}"
  echo "xcloom-toolchain: cannot verify ${{file}}: set its SHA-256 (XCLOOM_SWIFT_SHA256 / XCLOOM_LLVM_SHA256), install gpg for signed downloads, or set XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1 to skip verification" >&2
  exit 1
}}

SWIFT_RELEASE_TAG="swift-${{SWIFT_VERSION}}-RELEASE"
SWIFT_BRANCH_DIR="swift-${{SWIFT_VERSION}}-release"
SWIFT_TARBALL="${{SWIFT_RELEASE_TAG}}-${{SWIFT_PLATFORM_TAG}}.tar.gz"
SWIFT_URL="https://download.swift.org/${{SWIFT_BRANCH_DIR}}/${{SWIFT_PLATFORM_DIR}}/${{SWIFT_RELEASE_TAG}}/${{SWIFT_TARBALL}}"

if [[ ! -x "${{SWIFT_DIR}}/usr/bin/swiftc" ]]; then
  echo "xcloom-toolchain: downloading ${{SWIFT_URL}} ..."
  curl -fL --retry 3 -o "${{PREFIX}}/downloads/${{SWIFT_TARBALL}}" "${{SWIFT_URL}}"
  verify_download "${{PREFIX}}/downloads/${{SWIFT_TARBALL}}" "${{XCLOOM_SWIFT_SHA256:-}}" "${{SWIFT_URL}}.sig" "https://www.swift.org/keys/all-keys.asc"
  mkdir -p "${{SWIFT_DIR}}"
  tar -xzf "${{PREFIX}}/downloads/${{SWIFT_TARBALL}}" -C "${{SWIFT_DIR}}" --strip-components=1
  rm -f "${{PREFIX}}/downloads/${{SWIFT_TARBALL}}"
fi

# Auto-bridge rolling/non-Ubuntu SONAMEs into RUNPATH (${{SWIFT_DIR}}/usr/lib/swift/linux) cleanly without sudo:
#   libncursesw.so.6 -> libncurses.so.6
#   libxml2.so.16    -> libxml2.so.2
SWIFT_LINUX_LIB="${{SWIFT_DIR}}/usr/lib/swift/linux"
mkdir -p "${{SWIFT_LINUX_LIB}}"

find_host_soname() {{
  local name="$1"
  local dir
  for dir in /usr/lib /usr/lib64 /lib /lib64 "/usr/lib/${{HOST_ARCH}}-linux-gnu" "/lib/${{HOST_ARCH}}-linux-gnu"; do
    if [[ -e "${{dir}}/${{name}}" ]]; then
      echo "${{dir}}/${{name}}"
      return 0
    fi
  done
  return 1
}}

if [[ ! -e "${{SWIFT_LINUX_LIB}}/libncurses.so.6" ]] && ! find_host_soname "libncurses.so.6" >/dev/null; then
  if NCURSESW_LIB="$(find_host_soname "libncursesw.so.6")"; then
    ln -sf "${{NCURSESW_LIB}}" "${{SWIFT_LINUX_LIB}}/libncurses.so.6"
  fi
fi

if [[ ! -e "${{SWIFT_LINUX_LIB}}/libxml2.so.2" ]] && ! find_host_soname "libxml2.so.2" >/dev/null; then
  if LIBXML16="$(find_host_soname "libxml2.so.16")"; then
    ln -sf "${{LIBXML16}}" "${{SWIFT_LINUX_LIB}}/libxml2.so.2"
  elif LIBXML_ANY="$(find_host_soname "libxml2.so")"; then
    ln -sf "${{LIBXML_ANY}}" "${{SWIFT_LINUX_LIB}}/libxml2.so.2"
  fi
fi

# Prefer Darwin Mach-O capable ld64.lld probed via `ld64.lld -v`
if command -v ld64.lld >/dev/null 2>&1 && ld64.lld -v >/dev/null 2>&1; then
  ln -sf "$(command -v ld64.lld)" "${{BIN_DIR}}/ld64.lld"
elif [[ ! -x "${{LLVM_DIR}}/bin/ld64.lld" ]]; then
  LLVM_TARBALL="toolset-${{LLVM_ARCH}}.tar.gz"
  LLVM_URL="${{XCLOOM_DARWIN_LLD_URL:-https://github.com/xtool-org/darwin-tools-linux-llvm/releases/download/${{DARWIN_LLD_VERSION}}/${{LLVM_TARBALL}}}}"
  echo "xcloom-toolchain: downloading Darwin Mach-O linker from ${{LLVM_URL}} ..."
  curl -fL --retry 3 -o "${{PREFIX}}/downloads/${{LLVM_TARBALL}}" "${{LLVM_URL}}"
  verify_download "${{PREFIX}}/downloads/${{LLVM_TARBALL}}" "${{XCLOOM_LLVM_SHA256:-}}" "" ""
  mkdir -p "${{LLVM_DIR}}"
  tar -xzf "${{PREFIX}}/downloads/${{LLVM_TARBALL}}" -C "${{LLVM_DIR}}"
  rm -f "${{PREFIX}}/downloads/${{LLVM_TARBALL}}"
  ln -sf "${{LLVM_DIR}}/bin/ld64.lld" "${{BIN_DIR}}/ld64.lld"
  for dtool in dsymutil libtool lipo install_name_tool otool; do
    if [[ -x "${{LLVM_DIR}}/bin/${{dtool}}" ]]; then
      ln -sf "${{LLVM_DIR}}/bin/${{dtool}}" "${{BIN_DIR}}/${{dtool}}"
    fi
  done
else
  ln -sf "${{LLVM_DIR}}/bin/ld64.lld" "${{BIN_DIR}}/ld64.lld"
fi

for tool in swift swiftc clang clang++ llvm-ar llvm-ranlib lldb; do
  if [[ -x "${{SWIFT_DIR}}/usr/bin/${{tool}}" ]]; then
    ln -sf "${{SWIFT_DIR}}/usr/bin/${{tool}}" "${{BIN_DIR}}/${{tool}}"
  fi
done

touch "${{STAMP_FILE}}"
echo "xcloom-toolchain: ready at ${{PREFIX}} (${{HOST_ARCH}})"
echo "  1. Prepend toolchain PATH : export PATH=\"${{BIN_DIR}}:\$PATH\""
{sdk_step_line}
echo "  3. Verify readiness       : xcloom toolchain status"
"#
    ))
}

/// Generate a multi-stage `Dockerfile.linux-ios` (`x86_64` & `aarch64` multi-arch compatible).
pub fn generate_linux_ios_dockerfile(swift_version: &str) -> Result<String> {
    let swift_ver = validate_swift_version_token(swift_version)?;
    #[cfg(feature = "linux-cross")]
    let usage_run_comment = "#   docker run --rm -v /path/to/apple-sdks:/opt/apple-sdks:ro -v \"$PWD\":/work -w /work \\\n#     xcloom-linux-ios:latest xcloom linux-build --repo . --sdk /opt/apple-sdks/iPhoneOS.sdk --out ./App.ipa";
    #[cfg(not(feature = "linux-cross"))]
    let usage_run_comment = "#   # Linux runs XCLoom's 7 non-Apple-SDK tools (car, sign, preflight, xray, symbolicate, upload-asc, cache);\n#   # Apple-SDK iOS/macOS builds run on macOS or remote macOS workers:\n#   docker run --rm -v \"$PWD\":/work -w /work xcloom-linux-ios:latest xcloom preflight ./App.ipa";
    Ok(format!(
        r#"# syntax=docker/dockerfile:1
# XCLoom v0.10 — Multi-Stage Linux Image for XCLoom Tools & Toolchain Inspection (x86_64 & aarch64)
# Usage (build context MUST be the XCLoom repository root so Cargo.toml, Cargo.lock,
# rust-toolchain.toml, crates/, and skills/ are available to the builder stage):
#   docker build -f Dockerfile.linux-ios -t xcloom-linux-ios:latest /path/to/xcloom
{usage_run_comment}

FROM rust:1.98-bookworm AS xcloom-builder
WORKDIR /src/xcloom
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config protobuf-compiler ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY skills ./skills
RUN cargo build --release -p xcloom-cli --locked \
    && strip target/release/xcloom

FROM swift:{swift_ver}-noble AS runtime
# SHA-256 of the darwin-tools-linux-llvm toolset for the build architecture (required unless
# XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1). bubblewrap provides the sandbox for --untrusted builds.
ARG XCLOOM_LLVM_SHA256=""
ARG XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS="0"
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang llvm ca-certificates curl git xz-utils bubblewrap \
    && ARCH="$(uname -m)" \
    && case "$ARCH" in x86_64|amd64) LLVM_ARCH="x86_64" ;; aarch64|arm64) LLVM_ARCH="aarch64" ;; *) echo "unsupported arch: $ARCH" >&2; exit 1 ;; esac \
    && curl -fL --retry 3 -o /tmp/toolset.tar.gz "https://github.com/xtool-org/darwin-tools-linux-llvm/releases/download/v1.1.0/toolset-${{LLVM_ARCH}}.tar.gz" \
    && if [ -n "$XCLOOM_LLVM_SHA256" ]; then echo "$XCLOOM_LLVM_SHA256  /tmp/toolset.tar.gz" | sha256sum -c -; \
       elif [ "$XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS" != "1" ]; then echo "set --build-arg XCLOOM_LLVM_SHA256=<sha256> (or XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1)" >&2; exit 1; fi \
    && tar -xzf /tmp/toolset.tar.gz -C /usr/local \
    && rm -f /tmp/toolset.tar.gz \
    && /usr/local/bin/ld64.lld -v >/dev/null \
    && rm -rf /var/lib/apt/lists/*

COPY --from=xcloom-builder /src/xcloom/target/release/xcloom /usr/local/bin/xcloom

ENV PATH="/usr/local/bin:/usr/bin:/bin" \
    XCLOOM_IPHONEOS_SDK="/opt/apple-sdks/iPhoneOS.sdk"

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/xcloom"]
CMD ["toolchain", "status"]
"#
    ))
}

pub(crate) fn format_toolchain_metal_line(gov: &Value) -> String {
    if gov["metal_toolchain_installed"].as_bool() == Some(true) {
        let path_note = gov["metal_toolchain_path"]
            .as_str()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        format!("  Metal Toolchain       : installed{path_note}")
    } else {
        let hint = gov["metal_toolchain_remediation"]
            .as_str()
            .unwrap_or(METAL_TOOLCHAIN_INSTALL_HINT);
        format!("  Metal Toolchain       : missing (run `{hint}`)")
    }
}

fn format_resolved_xcode_summary(xc: &serde_json::Map<String, Value>) -> String {
    if xc.get("is_clt_only").and_then(Value::as_bool) == Some(true) {
        let dir = xc
            .get("developer_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("/Library/Developer/CommandLineTools");
        return format!("Command Line Tools ({dir})");
    }
    format!(
        "Xcode {} ({}, {})",
        xc.get("version").and_then(Value::as_str).unwrap_or("?"),
        xc.get("build_version")
            .and_then(Value::as_str)
            .unwrap_or("?"),
        xc.get("channel").and_then(Value::as_str).unwrap_or("?")
    )
}

pub fn run_toolchain_sub(sub: ToolchainSub, out: crate::output::Output) -> Result<()> {
    match sub {
        ToolchainSub::Status {
            repo,
            sdk,
            xcode,
            policy,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let repo_opt = repo
                .as_deref()
                .and_then(|p| fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf())));
            let parsed_pol = parse_policy_choice(Some(&policy))?;
            let gov = collect_version_governance_with_req(
                repo_opt.as_deref(),
                None,
                None,
                sdk.as_deref(),
                None,
                xcode.as_deref(),
                parsed_pol,
            );
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&gov)?);
                return Ok(());
            }
            println!(
                "XCLoom Toolchain Governance ({}/{})",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            if let Some(arr) = gov["installed_xcodes"].as_array() {
                println!("  Installed Xcodes      : {}", arr.len());
                for xc in arr {
                    println!(
                        "    - Xcode {} ({}, {}) -> {}",
                        xc["version"].as_str().unwrap_or("?"),
                        xc["build_version"].as_str().unwrap_or("?"),
                        xc["channel"].as_str().unwrap_or("Release"),
                        xc["developer_dir"].as_str().unwrap_or("")
                    );
                }
            }
            if gov["xcode_version_lock"]["locked"].as_bool() == Some(true) {
                println!(
                    "  Version Lock          : {} ({})",
                    gov["xcode_version_lock"]["requirement"]
                        .as_str()
                        .unwrap_or(""),
                    gov["xcode_version_lock"]["source"]
                        .as_str()
                        .unwrap_or("pinned")
                );
            } else {
                println!("  Version Lock          : unlocked (policy-resolved)");
            }
            if let Some(dev_xc) = gov["resolved_development_xcode"].as_object() {
                println!(
                    "  Development Policy    : {}",
                    format_resolved_xcode_summary(dev_xc)
                );
            }
            if let Some(rel_xc) = gov["resolved_release_xcode"].as_object() {
                println!(
                    "  ReleaseAppStore Policy: {}",
                    format_resolved_xcode_summary(rel_xc)
                );
            }
            if let Some(compat) = gov["swift_sdk_compatibility"].as_object() {
                let ok = compat.get("compatible").and_then(Value::as_bool) == Some(true);
                println!(
                    "  Swift <-> SDK Matrix  : {} (Swift {} vs SDK {})",
                    if ok { "OK" } else { "MISMATCH" },
                    compat
                        .get("host_swift_version")
                        .and_then(Value::as_str)
                        .unwrap_or("?"),
                    compat
                        .get("sdk_version")
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                );
                if let Some(w) = compat.get("warning").and_then(Value::as_str) {
                    println!("    warning: {w}");
                }
            }
            println!("{}", format_toolchain_metal_line(&gov));
            let linux_ready = gov["linux_toolchain"]["ready"].as_bool().unwrap_or(false);
            println!("  Linux Cross Ready     : {linux_ready}");
        }
        ToolchainSub::SetupScript {
            arch,
            swift_version,
            prefix,
            out: out_path,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let script = generate_linux_setup_script(&arch, &swift_version, &prefix)?;
            if let Some(ref out_p) = out_path {
                if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(out_p, &script)
                    .with_context(|| format!("writing {}", out_p.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(out_p, fs::Permissions::from_mode(0o755));
                }
            }
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "arch": normalize_linux_arch_choice(&arch)?,
                    "swift_version": swift_version,
                    "prefix": prefix,
                    "out": out_path,
                    "script": script,
                }))?);
            } else if let Some(out_p) = out_path {
                println!(
                    "xcloom toolchain setup-script: wrote {} ({} bytes)",
                    out_p.display(),
                    script.len()
                );
            } else {
                print!("{script}");
            }
        }
        ToolchainSub::Dockerfile {
            swift_version,
            out: out_path,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let dockerfile = generate_linux_ios_dockerfile(&swift_version)?;
            if let Some(ref out_p) = out_path {
                if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(out_p, &dockerfile)
                    .with_context(|| format!("writing {}", out_p.display()))?;
            }
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "swift_version": swift_version,
                    "out": out_path,
                    "dockerfile": dockerfile,
                }))?);
            } else if let Some(out_p) = out_path {
                println!(
                    "xcloom toolchain dockerfile: wrote {} ({} bytes)",
                    out_p.display(),
                    dockerfile.len()
                );
            } else {
                print!("{dockerfile}");
            }
        }
    }
    Ok(())
}

pub fn run_mcp_toolchain(args_obj: &Value) -> Result<String> {
    let action = args_obj["action"].as_str().unwrap_or("status");
    let repo_p = args_obj["repo_dir"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let confine_base = repo_p.clone().unwrap_or_else(|| PathBuf::from("."));

    match action {
        "status" => {
            let sdk_p = args_obj["sdk_path"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            let xcode_req = args_obj["xcode"].as_str().filter(|s| !s.trim().is_empty());
            let parsed_pol = parse_policy_choice(args_obj["policy"].as_str())?;
            let gov = collect_version_governance_with_req(
                repo_p.as_deref(),
                None,
                None,
                sdk_p.as_deref(),
                None,
                xcode_req,
                parsed_pol,
            );
            Ok(serde_json::to_string_pretty(&gov)?)
        }
        "setup_script" | "setup-script" => {
            let arch = args_obj["arch"].as_str().unwrap_or("auto");
            let swift_ver = args_obj["swift_version"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_LINUX_SWIFT_VERSION);
            let prefix = args_obj["prefix"]
                .as_str()
                .unwrap_or("$HOME/.local/share/xcloom/linux-toolchain");
            let script = generate_linux_setup_script(arch, swift_ver, prefix)?;
            let mut written_out = None;
            if let Some(out_s) = args_obj["out"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.trim().is_empty())
            {
                let out_p = confine_mcp_out_dir(&confine_base, out_s)?;
                if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_p, &script)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&out_p, fs::Permissions::from_mode(0o755));
                }
                written_out = Some(out_p);
            }
            Ok(serde_json::to_string_pretty(&json!({
                "arch": normalize_linux_arch_choice(arch)?,
                "swift_version": swift_ver,
                "prefix": prefix,
                "out": written_out,
                "script": script,
            }))?)
        }
        "dockerfile" => {
            let swift_ver = args_obj["swift_version"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_LINUX_SWIFT_VERSION);
            let df = generate_linux_ios_dockerfile(swift_ver)?;
            let mut written_out = None;
            if let Some(out_s) = args_obj["out"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.trim().is_empty())
            {
                let out_p = confine_mcp_out_dir(&confine_base, out_s)?;
                if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_p, &df)?;
                written_out = Some(out_p);
            }
            Ok(serde_json::to_string_pretty(&json!({
                "swift_version": swift_ver,
                "out": written_out,
                "dockerfile": df,
            }))?)
        }
        other => bail!("unknown xcloom_toolchain action: {other}"),
    }
}

#[cfg(test)]
#[path = "toolchain_cli_tests.rs"]
pub(crate) mod tests;
