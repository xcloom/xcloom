use crate::hot_reload::XCLOOM_HOT_AGENT_SWIFT;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use xcloom_core::config::{home_dir, ApplePlatform};
use xcloom_core::toolchain::{resolve_xcode_install, SdkManifest, ToolchainSelectionPolicy};
use xcloom_sign::{sign_macho_file, verify_signature_pure, PureSignOptions, SigningMaterial};

/// Default loopback TCP port bound by `libXCLoomHotAgent.dylib` when `XCLOOM_HOT_PORT` is unset.
pub const DEFAULT_HOT_AGENT_PORT: u16 = 8790;

/// Embedded C `__attribute__((constructor))` bootstrapper + verified Apple SwiftUI/AttributeGraph
/// `swiftcall` invalidation bridge linked into `libXCLoomHotAgent.dylib`.
/// Reads `XCLOOM_HOT_PORT` (falling back to `XCLOOM_NODE_PORT`, default `8790`) via `getenv` and
/// dispatches `XCLoomHotAgent` startup onto the main queue (`dispatch_async(dispatch_get_main_queue(), ...)`)
/// cleanly after host process launch without requiring a single line of app source changes.
pub const XCLOOM_HOT_AGENT_BOOTSTRAP_C: &str = r#"
#ifdef __APPLE__
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

extern void xcloom_hot_agent_start_on_port(uint16_t port);

typedef void *(*xcloom_swift_getter_fn)(void * __attribute__((swift_context)) self) __attribute__((swiftcall));
typedef void (*xcloom_swift_void_method_fn)(void * __attribute__((swift_context)) self) __attribute__((swiftcall));
typedef void (*xcloom_swift_static_void_fn)(void) __attribute__((swiftcall));
typedef void *(*xcloom_swift_default_tx_fn)(void) __attribute__((swiftcall));
typedef uint32_t (*xcloom_swift_empty_tx_fn)(void *tx_word, void * __attribute__((swift_context)) self) __attribute__((swiftcall));
typedef void (*xcloom_ag_invalidate_all_fn)(void *graph);
typedef void (*xcloom_swift_release_fn)(void *obj);
typedef uint8_t (*xcloom_swift_bool_getter_fn)(void * __attribute__((swift_context)) self) __attribute__((swiftcall));
typedef void (*xcloom_swift_bool_setter_fn)(uint8_t val, void * __attribute__((swift_context)) self) __attribute__((swiftcall));

int xcloom_swiftui_enable_accessibility(void *hosting_view_ptr) {
    if (!hosting_view_ptr) {
        return 0;
    }
    void *get_en = dlsym(RTLD_DEFAULT, "$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvgTj");
    void *set_en = dlsym(RTLD_DEFAULT, "$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvsTj");
    if (!set_en) {
        return 0;
    }
    uint8_t cur = get_en ? ((xcloom_swift_bool_getter_fn)get_en)(hosting_view_ptr) : 0;
    if (!cur) {
        ((xcloom_swift_bool_setter_fn)set_en)(1, hosting_view_ptr);
        void *upd = dlsym(RTLD_DEFAULT, "$s7SwiftUI14_UIHostingViewC30updateAccessibilityEnvironmentyyF");
        if (upd) {
            ((xcloom_swift_void_method_fn)upd)(hosting_view_ptr);
        }
        return 1;
    }
    return 0;
}

int xcloom_swiftui_invalidate_replaceable_views(void) {
    void *sym = dlsym(RTLD_DEFAULT, "$s7SwiftUI20DebugReplaceableViewV20invalidateEverythingyyFZ");
    if (!sym) {
        sym = dlsym(RTLD_DEFAULT, "$s7SwiftUI20DebugReplaceableViewP20invalidateEverythingyyFZ");
    }
    if (!sym) {
        return 0;
    }
    ((xcloom_swift_static_void_fn)sym)();
    return 1;
}

int xcloom_swiftui_invalidate_view_graph(void *view_graph_ptr) {
    if (!view_graph_ptr) {
        return 0;
    }
    int did_work = 0;
    void *get_graph = dlsym(RTLD_DEFAULT, "$s7SwiftUI9GraphHostC5graphSo10AGGraphRefavg");
    void *inv_all = dlsym(RTLD_DEFAULT, "AGGraphInvalidateAllValues");
    if (get_graph && inv_all) {
        void *ag = ((xcloom_swift_getter_fn)get_graph)(view_graph_ptr);
        if (ag) {
            ((xcloom_ag_invalidate_all_fn)inv_all)(ag);
            did_work |= 1;
        }
    }
    /* Deliberately skip GraphHost.incrementPhase() so @State / @StateObject / @Observable
     * storage slots stay intact while SwiftUI re-evaluates body with patched code. */
    void *default_tx = dlsym(RTLD_DEFAULT, "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VFfA_");
    void *empty_tx = dlsym(RTLD_DEFAULT, "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VF");
    if (default_tx && empty_tx) {
        void *tx = ((xcloom_swift_default_tx_fn)default_tx)();
        (void)((xcloom_swift_empty_tx_fn)empty_tx)(tx, view_graph_ptr);
        did_work |= 2;
    }
    void *flush_tx = dlsym(RTLD_DEFAULT, "$s7SwiftUI9GraphHostC17flushTransactionsyyF");
    if (flush_tx) {
        ((xcloom_swift_void_method_fn)flush_tx)(view_graph_ptr);
        did_work |= 4;
    }
    return did_work;
}

int xcloom_swiftui_invalidate_hosting_view(void *hosting_view_ptr, int is_uikit) {
    if (!hosting_view_ptr) {
        return 0;
    }
    xcloom_swift_release_fn swift_rel =
        (xcloom_swift_release_fn)dlsym(RTLD_DEFAULT, "swift_release");
    void *vg = NULL;
    const char *vg_sym = is_uikit
        ? "$s7SwiftUI14_UIHostingViewC9viewGraphAA0dF0Cvg"
        : "$s7SwiftUI13NSHostingViewC9viewGraphAA0dF0Cvg";
    void *get_vg = dlsym(RTLD_DEFAULT, vg_sym);
    if (get_vg) {
        vg = ((xcloom_swift_getter_fn)get_vg)(hosting_view_ptr);
    }
    if (!vg) {
        const char *vgh_sym = is_uikit
            ? "$s7SwiftUI14_UIHostingViewC13viewGraphHostAA0dfG0Cvg"
            : "$s7SwiftUI13NSHostingViewC13viewGraphHostAA0dfG0Cvg";
        void *get_vgh = dlsym(RTLD_DEFAULT, vgh_sym);
        void *vgh_vg = dlsym(RTLD_DEFAULT, "$s7SwiftUI13ViewGraphHostC04viewD0AA0cD0Cvg");
        if (get_vgh && vgh_vg) {
            void *vgh = ((xcloom_swift_getter_fn)get_vgh)(hosting_view_ptr);
            if (vgh) {
                vg = ((xcloom_swift_getter_fn)vgh_vg)(vgh);
                if (swift_rel) {
                    swift_rel(vgh);
                }
            }
        }
    }
    int did_work = xcloom_swiftui_invalidate_view_graph(vg);
    if (swift_rel && vg) {
        swift_rel(vg);
    }
    const char *needs_sym = is_uikit
        ? "$s7SwiftUI14_UIHostingViewC14setNeedsUpdateyyF"
        : "$s7SwiftUI13NSHostingViewC14setNeedsUpdateyyF";
    void *set_needs = dlsym(RTLD_DEFAULT, needs_sym);
    if (set_needs) {
        ((xcloom_swift_void_method_fn)set_needs)(hosting_view_ptr);
        did_work |= 8;
    }
    return did_work;
}

__attribute__((constructor))
static void xcloom_hot_agent_bootstrap_ctor(void) {
    const char *disabled = getenv("XCLOOM_HOT_DISABLE");
    if (disabled && (disabled[0] == '1' || disabled[0] == 't' || disabled[0] == 'T')) {
        return;
    }

    uint16_t port = 8790;
    const char *raw = getenv("XCLOOM_HOT_PORT");
    if (!raw || raw[0] == '\0') {
        raw = getenv("XCLOOM_NODE_PORT");
    }
    if (raw && raw[0] != '\0') {
        if (raw[0] < '0' || raw[0] > '9') {
            return;
        }
        char *endptr = NULL;
        long parsed = strtol(raw, &endptr, 10);
        if (endptr == raw || !endptr || *endptr != '\0' || parsed < 0 || parsed > 65535) {
            return;
        }
        port = (uint16_t)parsed;
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        xcloom_hot_agent_start_on_port(port);
    });
}
#else
int xcloom_hot_agent_bootstrap_non_apple_stub(void) { return 0; }
#endif
"#;

/// Default user-level cache directory (`~/.cache/xcloom/agent`) for compiled `libXCLoomHotAgent` dylibs.
pub fn default_hot_agent_cache_dir() -> PathBuf {
    home_dir().join(".cache").join("xcloom").join("agent")
}

/// Validate CPU architecture identifier (`arm64`, `arm64e`, `x86_64`, `arm64_32`).
pub fn normalize_agent_arch(arch: &str) -> Result<String> {
    let clean = arch.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 24
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("invalid target architecture '{arch}' for libXCLoomHotAgent.dylib");
    }
    Ok(clean)
}

/// Build the target triple (`<arch>-apple-<os><min_ver>[-simulator]`) for `platform`, `arch`, and `min_os`.
pub fn agent_target_triple(platform: ApplePlatform, arch: &str, min_os: &str) -> String {
    let ver = if min_os.trim().is_empty() {
        platform.fallback_min_os()
    } else {
        min_os.trim()
    };
    match platform {
        ApplePlatform::MacOs => format!("{arch}-apple-macosx{ver}"),
        ApplePlatform::Ios => format!("{arch}-apple-ios{ver}"),
        ApplePlatform::IosSimulator => format!("{arch}-apple-ios{ver}-simulator"),
        ApplePlatform::TvOs => format!("{arch}-apple-tvos{ver}"),
        ApplePlatform::WatchOs => format!("{arch}-apple-watchos{ver}"),
        ApplePlatform::VisionOs => format!("{arch}-apple-xros{ver}"),
    }
}

/// Compute the deterministic cache filename `libXCLoomHotAgent-<platform>-<arch>-<hash>.dylib`.
pub fn hot_agent_dylib_filename(
    platform: ApplePlatform,
    arch: &str,
    sdk_path: Option<&Path>,
) -> Result<String> {
    let clean_arch = normalize_agent_arch(arch)?;
    let plat_str = platform.as_str();
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-hot-agent-v0.9\0");
    hasher.update(plat_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(clean_arch.as_bytes());
    hasher.update(b"\0");
    if let Some(sdk) = sdk_path {
        hasher.update(sdk.to_string_lossy().as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(XCLOOM_HOT_AGENT_SWIFT.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcloom_sim::device_agent_sources::XCLOOM_HOT_RESOURCE_ROUTER_SWIFT.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_HOT_AGENT_BOOTSTRAP_C.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let short_hash = &digest[..12];
    Ok(format!(
        "libXCLoomHotAgent-{plat_str}-{clean_arch}-{short_hash}.dylib"
    ))
}

/// Build environment variable pairs to zero-invasively inject `libXCLoomHotAgent.dylib` into a
/// launched Simulator (`SIMCTL_CHILD_DYLD_INSERT_LIBRARIES`) or macOS/native process (`DYLD_INSERT_LIBRARIES`),
/// always provisioning a non-empty `XCLOOM_RUNNER_TOKEN`.
pub fn hot_agent_injection_env(
    dylib_path: &Path,
    port: u16,
    is_simulator: bool,
) -> Vec<(String, String)> {
    let token = std::env::var("XCLOOM_RUNNER_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(xcloom_sim::runtime_launch::generate_runner_token);
    hot_agent_injection_env_with_token(dylib_path, port, is_simulator, &token)
}

/// Variant of [`hot_agent_injection_env`] accepting an explicit bearer token for `XCLOOM_RUNNER_TOKEN`.
pub fn hot_agent_injection_env_with_token(
    dylib_path: &Path,
    port: u16,
    is_simulator: bool,
    runner_token: &str,
) -> Vec<(String, String)> {
    let effective_port = if port == 0 {
        DEFAULT_HOT_AGENT_PORT
    } else {
        port
    };
    let dylib_str = dylib_path.to_string_lossy().into_owned();
    let port_str = effective_port.to_string();
    let tok = runner_token.trim().to_string();
    if !tok.is_empty() && effective_port > 0 {
        crate::hot_reload::register_hot_agent_token(effective_port, &tok);
    }

    if is_simulator {
        let mut out = vec![
            ("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES".to_string(), dylib_str),
            ("SIMCTL_CHILD_XCLOOM_HOT_PORT".to_string(), port_str.clone()),
            ("SIMCTL_CHILD_XCLOOM_NODE_PORT".to_string(), port_str),
        ];
        if !tok.is_empty() {
            out.push(("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN".to_string(), tok));
        }
        out
    } else {
        let mut out = vec![
            ("DYLD_INSERT_LIBRARIES".to_string(), dylib_str),
            ("XCLOOM_HOT_PORT".to_string(), port_str.clone()),
            ("XCLOOM_NODE_PORT".to_string(), port_str),
        ];
        if !tok.is_empty() {
            out.push(("XCLOOM_RUNNER_TOKEN".to_string(), tok));
        }
        out
    }
}

/// Compile and cache `~/.cache/xcloom/agent/libXCLoomHotAgent-<platform>-<arch>-<hash>.dylib`,
/// bundling `XCLOOM_HOT_AGENT_SWIFT` + `XCLOOM_HOT_AGENT_BOOTSTRAP_C` and ad-hoc signing with `xcloom_sign`.
pub fn ensure_hot_agent_dylib(
    platform: ApplePlatform,
    arch: &str,
    sdk_path: Option<&Path>,
) -> Result<PathBuf> {
    let cache_dir = default_hot_agent_cache_dir();
    ensure_hot_agent_dylib_in_dir(&cache_dir, platform, arch, sdk_path)
}

/// Hermetic variant of [`ensure_hot_agent_dylib`] targeting an explicit `cache_dir`.
pub fn ensure_hot_agent_dylib_in_dir(
    cache_dir: &Path,
    plat: ApplePlatform,
    arch: &str,
    sdk_path: Option<&Path>,
) -> Result<PathBuf> {
    let clean_arch = normalize_agent_arch(arch)?;
    fs::create_dir_all(cache_dir)
        .with_context(|| format!("creating agent cache dir {}", cache_dir.display()))?;

    let resolved_sdk = match sdk_path {
        Some(p) => Some(p.to_path_buf()),
        None => discover_sdk_for_platform(plat),
    };

    let filename = hot_agent_dylib_filename(plat, &clean_arch, resolved_sdk.as_deref())?;
    let cached_dylib = cache_dir.join(&filename);
    if cached_dylib.is_file()
        && let Ok(rep) = verify_signature_pure(&cached_dylib)
        && rep.valid
    {
        return Ok(cached_dylib);
    }

    let sdk = resolved_sdk.ok_or_else(|| {
        anyhow::anyhow!(
            "unable to locate Apple SDK for platform '{}' while building {}",
            plat.as_str(),
            filename
        )
    })?;

    let min_os = SdkManifest::load_or_probe(&sdk)
        .ok()
        .and_then(|m| m.resolve_deployment_target(None).ok())
        .unwrap_or_else(|| plat.fallback_min_os().to_string());
    let triple = agent_target_triple(plat, &clean_arch, &min_os);

    let scratch_id = Uuid::new_v4().simple().to_string();
    let build_dir = cache_dir.join(format!(".build-{scratch_id}"));
    fs::create_dir_all(&build_dir)?;

    let compile_res = (|| -> Result<()> {
        let c_src = build_dir.join("xcloom_hot_agent_bootstrap.c");
        let c_obj = build_dir.join("xcloom_hot_agent_bootstrap.o");
        let swift_src = build_dir.join("XCLoomHotAgent.swift");
        let router_swift_src = build_dir.join("XCLoomResourceRouter.swift");
        let tmp_dylib = build_dir.join(&filename);

        fs::write(&c_src, XCLOOM_HOT_AGENT_BOOTSTRAP_C)?;
        fs::write(&swift_src, XCLOOM_HOT_AGENT_SWIFT)?;
        fs::write(
            &router_swift_src,
            xcloom_sim::device_agent_sources::XCLOOM_HOT_RESOURCE_ROUTER_SWIFT,
        )?;

        let mut clang_cmd = resolve_clang_command();
        clang_cmd
            .args(["-O2", "-fblocks", "-c"])
            .arg("-isysroot")
            .arg(&sdk)
            .arg("-target")
            .arg(&triple)
            .arg(&c_src)
            .arg("-o")
            .arg(&c_obj)
            .env("TMPDIR", &build_dir);
        let clang_out = clang_cmd
            .output()
            .context("invoking clang for XCLOOM_HOT_AGENT_BOOTSTRAP_C")?;
        if !clang_out.status.success() {
            bail!(
                "clang failed compiling XCLOOM_HOT_AGENT_BOOTSTRAP_C: {}",
                String::from_utf8_lossy(&clang_out.stderr)
            );
        }

        let mut swiftc_cmd = resolve_swiftc_command();
        swiftc_cmd
            .arg("-sdk")
            .arg(&sdk)
            .arg("-target")
            .arg(&triple)
            .args([
                "-emit-library",
                "-parse-as-library",
                "-module-name",
                "XCLoomHotAgent",
                "-DXCLOOM_RESOURCE_ROUTER_STANDALONE",
                "-Onone",
                "-Xlinker",
                "-install_name",
                "-Xlinker",
                "@rpath/libXCLoomHotAgent.dylib",
                "-Xlinker",
                "-headerpad_max_install_names",
            ])
            .arg(&swift_src)
            .arg(&router_swift_src)
            .arg(&c_obj)
            .arg("-o")
            .arg(&tmp_dylib)
            .env("TMPDIR", &build_dir);

        let swiftc_out = swiftc_cmd
            .output()
            .context("invoking swiftc for libXCLoomHotAgent.dylib")?;
        if !swiftc_out.status.success() {
            bail!(
                "swiftc failed compiling libXCLoomHotAgent.dylib:\n{}",
                String::from_utf8_lossy(&swiftc_out.stderr)
            );
        }

        let sign_opts = PureSignOptions {
            identifier: format!("io.xcloom.hot-agent.{}.{}", plat.as_str(), clean_arch),
            team_id: String::new(),
            entitlements: None,
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        };
        sign_macho_file(&tmp_dylib, &sign_opts)
            .context("ad-hoc signing libXCLoomHotAgent.dylib with xcloom_sign")?;

        let verify_rep = verify_signature_pure(&tmp_dylib)
            .context("verifying ad-hoc signature on libXCLoomHotAgent.dylib")?;
        if !verify_rep.valid {
            bail!("ad-hoc signature verification failed on libXCLoomHotAgent.dylib");
        }

        let staged = cache_dir.join(format!(".{filename}.{scratch_id}.tmp"));
        fs::copy(&tmp_dylib, &staged)?;
        fs::rename(&staged, &cached_dylib)?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&build_dir);
    compile_res?;
    Ok(cached_dylib)
}

fn discover_sdk_for_platform(platform: ApplePlatform) -> Option<PathBuf> {
    if let Ok(xc) = resolve_xcode_install(None, None, ToolchainSelectionPolicy::Development) {
        let cand = xc.sdk_dir(platform);
        if cand.is_dir() {
            return Some(cand);
        }
    }
    if cfg!(target_os = "macos")
        && let Ok(out) = Command::new("/usr/bin/xcrun")
            .args(["--sdk", platform.sdk_platform_name(), "--show-sdk-path"])
            .output()
        && out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn resolve_clang_command() -> Command {
    if let Ok(xc) = resolve_xcode_install(None, None, ToolchainSelectionPolicy::Development) {
        let tc_clang = xc
            .developer_dir
            .join("Toolchains/XcodeDefault.xctoolchain/usr/bin/clang");
        if tc_clang.is_file() {
            return Command::new(tc_clang);
        }
        let clt_clang = xc.developer_dir.join("usr/bin/clang");
        if clt_clang.is_file() {
            return Command::new(clt_clang);
        }
    }
    let default_xcode_clang = Path::new(
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang",
    );
    if default_xcode_clang.is_file() {
        Command::new(default_xcode_clang)
    } else {
        Command::new("clang")
    }
}

fn resolve_swiftc_command() -> Command {
    if let Ok(xc) = resolve_xcode_install(None, None, ToolchainSelectionPolicy::Development) {
        let tc_swiftc = xc
            .developer_dir
            .join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc");
        if tc_swiftc.is_file() {
            return Command::new(tc_swiftc);
        }
        let clt_swiftc = xc.developer_dir.join("usr/bin/swiftc");
        if clt_swiftc.is_file() {
            return Command::new(clt_swiftc);
        }
    }
    let default_xcode_swiftc = Path::new(
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc",
    );
    if default_xcode_swiftc.is_file() {
        Command::new(default_xcode_swiftc)
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/xcrun");
        c.arg("swiftc");
        c
    } else {
        Command::new("swiftc")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    #[test]
    fn bootstrap_c_contains_constructor_getenv_and_main_queue_dispatch() {
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("__attribute__((constructor))"));
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("getenv(\"XCLOOM_HOT_PORT\")"));
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("8790"));
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("dispatch_async(dispatch_get_main_queue()"));
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("xcloom_hot_agent_start_on_port"));
    }

    #[test]
    fn injection_env_distinguishes_simulator_vs_native_dyld_insert() {
        let dylib =
            Path::new("/Users/dev/.cache/xcloom/agent/libXCLoomHotAgent-macos-arm64-abc123.dylib");

        let sim_env = hot_agent_injection_env(dylib, 9123, true);
        assert!(sim_env.iter().any(|(k, v)| {
            k == "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES" && v == &dylib.to_string_lossy()
        }));
        assert!(sim_env
            .iter()
            .any(|(k, v)| k == "SIMCTL_CHILD_XCLOOM_HOT_PORT" && v == "9123"));
        assert!(!sim_env.iter().any(|(k, _)| k == "DYLD_INSERT_LIBRARIES"));

        let mac_env = hot_agent_injection_env(dylib, 0, false);
        assert!(mac_env
            .iter()
            .any(|(k, v)| k == "DYLD_INSERT_LIBRARIES" && v == &dylib.to_string_lossy()));
        assert!(mac_env
            .iter()
            .any(|(k, v)| k == "XCLOOM_HOT_PORT" && v == "8790"));
    }

    #[test]
    fn cache_filename_is_deterministic_and_rejects_traversal_arch() {
        let sdk = Path::new("/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk");
        let f1 = hot_agent_dylib_filename(ApplePlatform::MacOs, "arm64", Some(sdk)).unwrap();
        let f2 = hot_agent_dylib_filename(ApplePlatform::MacOs, "ARM64", Some(sdk)).unwrap();
        assert_eq!(f1, f2);
        assert!(f1.starts_with("libXCLoomHotAgent-macos-arm64-"));
        assert!(f1.ends_with(".dylib"));

        let f_sim =
            hot_agent_dylib_filename(ApplePlatform::IosSimulator, "arm64", Some(sdk)).unwrap();
        assert_ne!(f1, f_sim);
        assert!(f_sim.starts_with("libXCLoomHotAgent-ios-simulator-arm64-"));

        for bad_arch in ["", "../arm64", "arm64/evil", "arm64;rm", "x86-64"] {
            assert!(
                normalize_agent_arch(bad_arch).is_err(),
                "expected '{bad_arch}' to be rejected"
            );
        }
    }

    #[test]
    fn target_triples_cover_all_apple_platforms() {
        assert_eq!(
            agent_target_triple(ApplePlatform::MacOs, "arm64", "15.0"),
            "arm64-apple-macosx15.0"
        );
        assert_eq!(
            agent_target_triple(ApplePlatform::IosSimulator, "arm64", "18.2"),
            "arm64-apple-ios18.2-simulator"
        );
        assert_eq!(
            agent_target_triple(ApplePlatform::Ios, "arm64", "18.0"),
            "arm64-apple-ios18.0"
        );
        assert_eq!(
            agent_target_triple(ApplePlatform::VisionOs, "arm64", ""),
            "arm64-apple-xros1.0"
        );
        assert_eq!(
            agent_target_triple(ApplePlatform::WatchOs, "arm64_32", "10.0"),
            "arm64_32-apple-watchos10.0"
        );
        assert_eq!(
            agent_target_triple(ApplePlatform::TvOs, "arm64", "17.0"),
            "arm64-apple-tvos17.0"
        );
    }

    #[test]
    fn default_cache_dir_ends_with_dot_cache_xcloom_agent() {
        let dir = default_hot_agent_cache_dir();
        assert!(dir.ends_with(".cache/xcloom/agent"), "dir={dir:?}");
    }

    #[test]
    fn hot_agent_dylib_filename_changes_when_sdk_path_changes() {
        let a = hot_agent_dylib_filename(
            ApplePlatform::IosSimulator,
            "arm64",
            Some(Path::new("/SDKs/iPhoneSimulator18.0.sdk")),
        )
        .unwrap();
        let b = hot_agent_dylib_filename(
            ApplePlatform::IosSimulator,
            "arm64",
            Some(Path::new("/SDKs/iPhoneSimulator18.2.sdk")),
        )
        .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn hot_agent_dylib_filename_normalizes_mixed_case_and_whitespace_arch() {
        let a = hot_agent_dylib_filename(ApplePlatform::MacOs, "  Arm64e ", None).unwrap();
        let b = hot_agent_dylib_filename(ApplePlatform::MacOs, "arm64e", None).unwrap();
        assert_eq!(a, b);
        assert!(a.contains("-arm64e-"));
    }

    #[test]
    fn normalize_agent_arch_accepts_all_apple_cpu_slices() {
        for valid in ["arm64", "arm64e", "x86_64", "arm64_32"] {
            assert_eq!(normalize_agent_arch(valid).unwrap(), valid);
        }
    }

    #[test]
    fn normalize_agent_arch_rejects_overlong_and_shell_metacharacters() {
        let overlong = "a".repeat(25);
        for bad in [overlong.as_str(), "arm64$1", "arm64`id`", "arm64\0", " "] {
            assert!(normalize_agent_arch(bad).is_err());
        }
    }

    #[test]
    fn hot_agent_injection_env_defaults_port_zero_to_8790_for_both_modes() {
        let p = Path::new("/tmp/libXCLoomHotAgent.dylib");
        let sim = hot_agent_injection_env(p, 0, true);
        let mac = hot_agent_injection_env(p, 0, false);
        assert!(sim
            .iter()
            .any(|(k, v)| k == "SIMCTL_CHILD_XCLOOM_HOT_PORT" && v == "8790"));
        assert!(mac
            .iter()
            .any(|(k, v)| k == "XCLOOM_HOT_PORT" && v == "8790"));
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn ensure_hot_agent_dylib_in_dir_fails_cleanly_when_explicit_sdk_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let missing_sdk = tmp.path().join("NonExistentSDK.sdk");
        let err = ensure_hot_agent_dylib_in_dir(
            tmp.path(),
            ApplePlatform::MacOs,
            "arm64",
            Some(&missing_sdk),
        )
        .unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn bootstrap_c_honors_xcloom_hot_disable_and_node_port_fallback() {
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("XCLOOM_HOT_DISABLE"));
        assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("XCLOOM_NODE_PORT"));
    }

    #[test]
    fn bootstrap_c_includes_verified_swiftui_attribute_graph_redraw_without_increment_phase() {
        for sym in [
            "AGGraphInvalidateAllValues",
            "$s7SwiftUI20DebugReplaceableViewV20invalidateEverythingyyFZ",
            "$s7SwiftUI14_UIHostingViewC9viewGraphAA0dF0Cvg",
            "$s7SwiftUI13NSHostingViewC9viewGraphAA0dF0Cvg",
            "$s7SwiftUI9GraphHostC5graphSo10AGGraphRefavg",
            "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VFfA_",
            "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VF",
            "$s7SwiftUI9GraphHostC17flushTransactionsyyF",
            "xcloom_swiftui_enable_accessibility",
            "$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvgTj",
            "$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvsTj",
            "$s7SwiftUI14_UIHostingViewC30updateAccessibilityEnvironmentyyF",
            "xcloom_swiftui_invalidate_hosting_view",
            "xcloom_swiftui_invalidate_replaceable_views",
            "__attribute__((swiftcall))",
            "__attribute__((swift_context))",
        ] {
            assert!(
                XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains(sym),
                "XCLOOM_HOT_AGENT_BOOTSTRAP_C missing `{sym}`"
            );
        }
        assert!(
            !XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("$s7SwiftUI9GraphHostC14incrementPhaseyyF"),
            "must NOT invoke GraphHost.incrementPhase() so @State storage stays intact"
        );
    }

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    #[test]
    fn simulator_hot_agent_dylib_compiles_cleanly_with_swiftui_redraw_bridge() {
        let sdk_out = Command::new("/usr/bin/xcrun")
            .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
            .output();
        let Ok(sdk_out) = sdk_out else { return };
        if !sdk_out.status.success() {
            return;
        }
        let sdk = PathBuf::from(String::from_utf8_lossy(&sdk_out.stdout).trim());
        if !sdk.is_dir() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dylib = ensure_hot_agent_dylib_in_dir(
            tmp.path(),
            ApplePlatform::IosSimulator,
            "arm64",
            Some(&sdk),
        )
        .expect("compile real iphonesimulator libXCLoomHotAgent.dylib");
        assert!(dylib.is_file());
        let nm = Command::new("/usr/bin/nm")
            .args(["-gU"])
            .arg(&dylib)
            .output()
            .expect("nm libXCLoomHotAgent.dylib");
        assert!(nm.status.success());
        let syms = String::from_utf8_lossy(&nm.stdout);
        for required in [
            "xcloom_hot_agent_start_on_port",
            "xcloom_swiftui_enable_accessibility",
            "xcloom_swiftui_invalidate_hosting_view",
            "xcloom_swiftui_invalidate_replaceable_views",
            "xcloom_swiftui_invalidate_view_graph",
        ] {
            assert!(
                syms.contains(required),
                "compiled simulator libXCLoomHotAgent.dylib missing `{required}`"
            );
        }
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_injection_env_port_and_mode_invariants(
            port in 0u16..=65535u16,
            is_sim in any::<bool>(),
            arch in "[a-zA-Z0-9_]{1,16}",
        ) {
            let clean = normalize_agent_arch(&arch).unwrap();
            prop_assert!(!clean.contains('/'));
            let fname = hot_agent_dylib_filename(ApplePlatform::IosSimulator, &clean, None).unwrap();
            prop_assert!(fname.ends_with(".dylib"));

            let p = PathBuf::from("/tmp").join(&fname);
            let env = hot_agent_injection_env(&p, port, is_sim);
            let want_port = if port == 0 { 8790 } else { port }.to_string();
            if is_sim {
                prop_assert_eq!(&env[0].0, "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES");
                prop_assert_eq!(&env[1].1, &want_port);
            } else {
                prop_assert_eq!(&env[0].0, "DYLD_INSERT_LIBRARIES");
                prop_assert_eq!(&env[1].1, &want_port);
            }
        }
    }
}
