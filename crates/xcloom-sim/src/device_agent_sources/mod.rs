use crate::physical_device::ExportedRunnerProject;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

/// Self-contained C Mach-O `LC_SYMTAB` `_$s...TX` + O(1) `_OBJC_CLASS_$_XCLoomHotPatch_` rebind constructor
/// linked into every physical-device hot-patch `.dylib` (shared from `xcloom_core::macho::XCLOOM_HOT_REBIND_C`).
pub const XCLOOM_DEVICE_HOT_REBIND_C: &str = xcloom_core::macho::XCLOOM_HOT_REBIND_C;

/// Pure-C async-signal-safe crash recorder, lock-free `64 KiB` seqlock mmap flight ring,
/// `__DATA,__crash_info` reader, and foreground termination sentinel compiled into
/// `libXCLoomHotKernel.dylib`.
pub const XCLOOM_CRASH_RECORDER_C: &str = include_str!("../../runtime/xcloom_crash_recorder.c");

/// Embedded C thin launcher stub compiled as the main executable of an opt-in two-layer `.dev`
/// bundle (`XCLoomCodeDylibRelPath`). Links only system `libobjc` + `CoreFoundation` (zero Gen-0
/// `LC_LOAD_DYLIB`), selects Gen-0 or staged Gen-N through the A2 generation store, installs
/// `objc_setHook_getImageName` for `Bundle(for:) == Bundle.main`, and invokes `xcloom_app_main`.
pub const XCLOOM_TWO_LAYER_STUB_C: &str = include_str!("../../runtime/xcloom_two_layer_stub.c");

/// Embedded C `__attribute__((constructor))` bootstrapper + verified Apple SwiftUI/AttributeGraph
/// `swiftcall` invalidation bridge linked into `libXCLoomHotKernel.dylib` (for physical devices and
/// `xcloom preview --live`). Starts `XCLoomHotAgent` on the main queue after host launch with zero
/// app source edits, and invalidates SwiftUI AttributeGraph values (`AGGraphInvalidateAllValues` +
/// `GraphHost.emptyTransaction` + `GraphHost.flushTransactions`) while intentionally skipping
/// `GraphHost.incrementPhase()` so `@State` / `@StateObject` / `@Observable` survive hot reloads.
pub const XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C: &str = r#"
#ifdef __APPLE__
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

extern void xcloom_device_hot_agent_autostart(void);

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
static void xcloom_device_hot_agent_bootstrap_ctor(void) {
    const char *disabled = getenv("XCLOOM_HOT_DISABLE");
    if (disabled && (disabled[0] == '1' || disabled[0] == 't' || disabled[0] == 'T')) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        xcloom_device_hot_agent_autostart();
    });
}
#else
int xcloom_device_hot_agent_bootstrap_non_apple_stub(void) { return 0; }
#endif
"#;

/// Canonical bundle filename for the minimal zero-UI hot-reload kernel dylib.
pub const XCLOOM_HOT_KERNEL_DYLIB_NAME: &str = "libXCLoomHotKernel.dylib";

/// Canonical bundle filename for the optional interactive `.dev` overlay dylib (excluded under `--no-overlay`).
pub const XCLOOM_DEV_OVERLAY_DYLIB_NAME: &str = "libXCLoomDevOverlay.dylib";

/// Embedded C `__attribute__((constructor))` bootstrapper linked into `libXCLoomDevOverlay.dylib`
/// so the optional interactive overlay registers its hooks with `libXCLoomHotKernel.dylib`.
pub const XCLOOM_DEV_OVERLAY_BOOTSTRAP_C: &str = r#"
#ifdef __APPLE__
#include <dispatch/dispatch.h>
#include <stdlib.h>

extern void xcloom_dev_overlay_autostart(void);

__attribute__((constructor))
static void xcloom_dev_overlay_bootstrap_ctor(void) {
    const char *disabled = getenv("XCLOOM_HOT_DISABLE");
    if (disabled && (disabled[0] == '1' || disabled[0] == 't' || disabled[0] == 'T')) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        xcloom_dev_overlay_autostart();
    });
}
#else
int xcloom_dev_overlay_bootstrap_non_apple_stub(void) { return 0; }
#endif
"#;

/// Virtual source prefix substituted for temporary build directories in compiled split runtime
/// dylibs so host workstation and CI runner paths never appear in shipped Mach-O binaries.
pub const XCLOOM_RUNTIME_PREFIX_MAP_DEST: &str = "/xcloom-runtime";

/// Upper bound on an optional `XCLOOM_REPRO_IOS_STATICLIB` `.a` archive (256 MiB), shared across
/// cache hashing and kernel linking so both enforce identical limits.
pub const MAX_REPRO_STATICLIB_BYTES: u64 = 256 * 1024 * 1024;

/// Compiler and Apple SDK versions that built the split iOS `.dev` runtime dylibs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IosRuntimeToolchainVersions {
    pub swift_version: String,
    pub clang_version: String,
    pub sdk_version: String,
    pub sdk_build_version: String,
}

/// Resolve and validate an optional `XCLOOM_REPRO_IOS_STATICLIB` path from a raw environment
/// string: trims whitespace, rejects symlinks and non-regular files, and enforces
/// [`MAX_REPRO_STATICLIB_BYTES`].
pub fn validate_repro_staticlib_path(raw: &str) -> Result<Option<PathBuf>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(trimmed);
    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("inspecting XCLOOM_REPRO_IOS_STATICLIB {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked XCLOOM_REPRO_IOS_STATICLIB: {}",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "XCLOOM_REPRO_IOS_STATICLIB is not a regular file: {}",
            path.display()
        );
    }
    if meta.len() > MAX_REPRO_STATICLIB_BYTES {
        bail!(
            "XCLOOM_REPRO_IOS_STATICLIB {} exceeds maximum size ({} > {MAX_REPRO_STATICLIB_BYTES} bytes)",
            path.display(),
            meta.len()
        );
    }
    Ok(Some(path))
}

/// Canonical SHA-256 over all embedded split runtime sources (Swift + C) compiled into
/// `libXCLoomHotKernel.dylib` and `libXCLoomDevOverlay.dylib`. Matches the release prebuild
/// workflow's `source_sha256` manifest field byte-for-byte.
pub fn ios_runtime_sources_sha256(branch_runtime_c: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-ios-runtime-sources-v1\0");
    hasher.update(XCLOOM_HOT_KERNEL_SWIFT.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_CRASH_RECORDER_C.as_bytes());
    hasher.update(b"\0");
    hasher.update(branch_runtime_c.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_DEV_OVERLAY_SWIFT.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_DEV_OVERLAY_BOOTSTRAP_C.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(target_os = "macos")]
fn run_xcrun_stdout(args: &[&str]) -> Result<String> {
    let out = Command::new("/usr/bin/xcrun")
        .args(args)
        .output()
        .with_context(|| format!("invoking /usr/bin/xcrun {args:?}"))?;
    if !out.status.success() {
        bail!(
            "/usr/bin/xcrun {args:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Probe the active macOS `iphoneos` Swift/Clang compiler and SDK versions.
#[cfg(target_os = "macos")]
pub fn probe_ios_runtime_toolchain_versions() -> Result<IosRuntimeToolchainVersions> {
    let swift_raw = run_xcrun_stdout(&["--sdk", "iphoneos", "swiftc", "--version"])?;
    let clang_raw = run_xcrun_stdout(&["--sdk", "iphoneos", "clang", "--version"])?;
    let sdk_version = run_xcrun_stdout(&["--sdk", "iphoneos", "--show-sdk-version"])?;
    let sdk_build_version = run_xcrun_stdout(&["--sdk", "iphoneos", "--show-sdk-build-version"])?;
    let swift_version = swift_raw
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("empty swiftc --version output"))?
        .to_string();
    let clang_version = clang_raw
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("empty clang --version output"))?
        .to_string();
    if sdk_version.is_empty() {
        bail!("empty iphoneos --show-sdk-version output");
    }
    Ok(IosRuntimeToolchainVersions {
        swift_version,
        clang_version,
        sdk_version,
        sdk_build_version,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn probe_ios_runtime_toolchain_versions() -> Result<IosRuntimeToolchainVersions> {
    bail!(
        "XCLOOM-BRANCH-PLATFORM-UNSUPPORTED: probing iphoneos runtime toolchain versions requires macOS with /usr/bin/xcrun"
    )
}

type ToolchainCacheKey = (Option<std::ffi::OsString>, Option<std::ffi::OsString>);

/// Keyed `(DEVELOPER_DIR, TOOLCHAINS)` fallible cache for active `iphoneos` toolchain versions.
/// Only successful probes are cached; errors are never cached so transient or corrected `xcrun`
/// environments recover immediately and callers fail closed instead of reusing `"unavailable"`.
pub fn cached_ios_runtime_toolchain_versions() -> Result<IosRuntimeToolchainVersions> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static CACHE: OnceLock<Mutex<HashMap<ToolchainCacheKey, IosRuntimeToolchainVersions>>> =
        OnceLock::new();
    let key: ToolchainCacheKey = (
        std::env::var_os("DEVELOPER_DIR"),
        std::env::var_os("TOOLCHAINS"),
    );
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = guard.get(&key) {
            return Ok(hit.clone());
        }
    }
    let probed = probe_ios_runtime_toolchain_versions()?;
    {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(key, probed.clone());
    }
    Ok(probed)
}

/// Metadata for a compiled `iphoneos` hot-reload runtime dylib (`libXCLoomHotKernel.dylib` or
/// `libXCLoomDevOverlay.dylib`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompiledDeviceHotAgentDylib {
    pub path: PathBuf,
    pub arch: String,
    pub target_triple: String,
    pub minos: String,
    pub sdk_version: String,
    pub adhoc_signed: bool,
    pub bytes: usize,
    pub sha256: String,
}

#[cfg(target_os = "macos")]
const MAX_COMPILED_IOS_DYLIB_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(target_os = "macos")]
fn finalize_compiled_ios_dylib(
    out: &Path,
    identifier: &str,
) -> Result<CompiledDeviceHotAgentDylib> {
    let sign_opts = xcloom_sign::PureSignOptions {
        identifier: identifier.to_string(),
        team_id: String::new(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: xcloom_sign::SigningMaterial::AdHoc,
    };
    xcloom_sign::sign_macho_file(out, &sign_opts)
        .with_context(|| format!("ad-hoc signing iphoneos {identifier}"))?;

    let bvs = xcloom_core::macho::macho_file_build_versions(out)?;
    let bv = bvs
        .iter()
        .find(|b| b.platform_id == xcloom_core::macho::PLATFORM_IOS && b.arch == "arm64")
        .ok_or_else(|| {
            anyhow::anyhow!("compiled {} lacks arm64 PLATFORM_IOS slice", out.display())
        })?;
    let sig = xcloom_sign::verify_signature_pure(out)?;
    let bytes =
        xcloom_core::fs_safe::read_bounded_regular_bytes(out, MAX_COMPILED_IOS_DYLIB_BYTES, None)
            .map_err(|e| e.into_anyhow(identifier, out, None, None))?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    Ok(CompiledDeviceHotAgentDylib {
        path: out.to_path_buf(),
        arch: "arm64".to_string(),
        target_triple: "arm64-apple-ios17.0".to_string(),
        minos: bv.minos.clone(),
        sdk_version: bv.sdk.clone(),
        adhoc_signed: sig.valid,
        bytes: bytes.len(),
        sha256,
    })
}

#[cfg(target_os = "macos")]
fn add_swift_prefix_map_args(cmd: &mut Command, raw_dir: &Path, canon_dir: &Path, dest: &str) {
    cmd.arg("-file-prefix-map")
        .arg(format!("{}={dest}", canon_dir.display()));
    if raw_dir != canon_dir {
        cmd.arg("-file-prefix-map")
            .arg(format!("{}={dest}", raw_dir.display()));
    }
}

#[cfg(target_os = "macos")]
fn compile_ios_c_objects(
    td_raw: &Path,
    td_canon: &Path,
    c_sources: &[(&str, &str)],
    with_blocks: bool,
) -> Result<Vec<PathBuf>> {
    let mut obj_paths = Vec::with_capacity(c_sources.len());
    for (idx, (name, src)) in c_sources.iter().enumerate() {
        let stem = Path::new(name)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("extra");
        let c_file = td_canon.join(format!("{idx}_{stem}.c"));
        let o_file = td_canon.join(format!("{idx}_{stem}.o"));
        fs::write(&c_file, src.as_bytes())?;
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args([
            "--sdk",
            "iphoneos",
            "clang",
            "-target",
            "arm64-apple-ios17.0",
            "-O2",
        ]);
        if with_blocks {
            cmd.arg("-fblocks");
        }
        cmd.arg(format!(
            "-ffile-prefix-map={}={XCLOOM_RUNTIME_PREFIX_MAP_DEST}",
            td_canon.display()
        ));
        if td_raw != td_canon {
            cmd.arg(format!(
                "-ffile-prefix-map={}={XCLOOM_RUNTIME_PREFIX_MAP_DEST}",
                td_raw.display()
            ));
        }
        cmd.args(["-Wall", "-Wextra", "-Werror", "-c"])
            .arg(&c_file)
            .arg("-o")
            .arg(&o_file);
        let c_out = cmd
            .output()
            .with_context(|| format!("invoking xcrun --sdk iphoneos clang for {name}"))?;
        if !c_out.status.success() {
            bail!(
                "compiling iphoneos {name} failed ({}): {}",
                c_out.status,
                String::from_utf8_lossy(&c_out.stderr).trim()
            );
        }
        obj_paths.push(o_file);
    }
    Ok(obj_paths)
}

/// Compile the minimal zero-UI `iphoneos` `arm64` hot-reload kernel `.dylib`
/// (`install_name: @executable_path/Frameworks/libXCLoomHotKernel.dylib`) from
/// [`XCLOOM_HOT_KERNEL_SWIFT`] + [`XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C`] + optional extra C
/// sources. Contains zero `UIWindow`, zero `CADisplayLink`, and zero `URLSession`/`sendEvent`
/// swizzling (only a pass-through `-[UIScene setDelegate:]` hook for `xcloom://` pairing links).
/// When `emit_module_dir` is `Some`, also emits `XCLoomHotKernel.swiftmodule` so
/// [`compile_ios_dev_overlay_dylib`] can link dynamically against it.
#[cfg(target_os = "macos")]
pub fn compile_ios_hot_kernel_dylib(
    out: &Path,
    emit_module_dir: Option<&Path>,
    extra_c_sources: &[(&str, &str)],
) -> Result<CompiledDeviceHotAgentDylib> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let td =
        tempfile::tempdir().context("creating temp dir for ios XCLoomHotKernel dylib build")?;
    let td_canon = fs::canonicalize(td.path()).unwrap_or_else(|_| td.path().to_path_buf());
    let mut c_list = Vec::with_capacity(2 + extra_c_sources.len());
    c_list.push((
        "xcloom_device_hot_agent_bootstrap.c",
        XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C,
    ));
    c_list.push(("xcloom_crash_recorder.c", XCLOOM_CRASH_RECORDER_C));
    c_list.extend_from_slice(extra_c_sources);
    let obj_paths = compile_ios_c_objects(td.path(), &td_canon, &c_list, true)?;

    let swift_src = td_canon.join("XCLoomHotKernel.swift");
    fs::write(&swift_src, XCLOOM_HOT_KERNEL_SWIFT.as_bytes())?;

    let install_name = format!("@executable_path/Frameworks/{XCLOOM_HOT_KERNEL_DYLIB_NAME}");
    let mut swiftc = Command::new("/usr/bin/xcrun");
    swiftc.args([
        "--sdk",
        "iphoneos",
        "swiftc",
        "-swift-version",
        "6",
        "-target",
        "arm64-apple-ios17.0",
        "-DDEBUG",
        "-emit-library",
        "-parse-as-library",
        "-module-name",
        "XCLoomHotKernel",
        "-Osize",
    ]);
    add_swift_prefix_map_args(
        &mut swiftc,
        td.path(),
        &td_canon,
        XCLOOM_RUNTIME_PREFIX_MAP_DEST,
    );
    swiftc
        .args([
            "-Xlinker",
            "-install_name",
            "-Xlinker",
            &install_name,
            "-Xlinker",
            "-headerpad_max_install_names",
            "-lobjc",
            "-framework",
            "CoreFoundation",
            "-framework",
            "Foundation",
        ])
        .arg(&swift_src);
    if let Some(mod_dir) = emit_module_dir {
        fs::create_dir_all(mod_dir).with_context(|| format!("creating {}", mod_dir.display()))?;
        let mod_canon = fs::canonicalize(mod_dir).unwrap_or_else(|_| mod_dir.to_path_buf());
        add_swift_prefix_map_args(&mut swiftc, mod_dir, &mod_canon, "/xcloom-runtime-mod");
        swiftc
            .arg("-emit-module")
            .arg("-emit-module-path")
            .arg(mod_canon.join("XCLoomHotKernel.swiftmodule"));
    }
    for obj in &obj_paths {
        swiftc.arg(obj);
    }
    if let Ok(repro_raw) = std::env::var("XCLOOM_REPRO_IOS_STATICLIB")
        && let Some(repro_a) = validate_repro_staticlib_path(&repro_raw)?
    {
        swiftc
            .args(["-Xlinker", "-force_load", "-Xlinker"])
            .arg(&repro_a);
    }
    swiftc.arg("-o").arg(out);

    let swift_out = swiftc.output().context(
        "invoking xcrun --sdk iphoneos swiftc for XCLoomHotKernel libXCLoomHotKernel.dylib",
    )?;
    if !swift_out.status.success() {
        bail!(
            "compiling iphoneos XCLoomHotKernel libXCLoomHotKernel.dylib failed ({}): {}",
            swift_out.status,
            String::from_utf8_lossy(&swift_out.stderr).trim()
        );
    }
    finalize_compiled_ios_dylib(out, "io.xcloom.hotkernel.ios.arm64")
}

#[cfg(not(target_os = "macos"))]
pub fn compile_ios_hot_kernel_dylib(
    _out: &Path,
    _emit_module_dir: Option<&Path>,
    _extra_c_sources: &[(&str, &str)],
) -> Result<CompiledDeviceHotAgentDylib> {
    bail!(
        "XCLOOM-BRANCH-PLATFORM-UNSUPPORTED: compiling 'ios' libXCLoomHotKernel.dylib requires macOS with xcrun --sdk iphoneos swiftc"
    )
}

/// Compile the optional interactive `.dev` overlay dylib
/// (`install_name: @executable_path/Frameworks/libXCLoomDevOverlay.dylib`) linking dynamically
/// against a previously compiled `libXCLoomHotKernel.dylib` and its `.swiftmodule`.
#[cfg(target_os = "macos")]
pub fn compile_ios_dev_overlay_dylib(
    out: &Path,
    kernel_dylib: &Path,
    kernel_module_dir: &Path,
) -> Result<CompiledDeviceHotAgentDylib> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let td =
        tempfile::tempdir().context("creating temp dir for ios XCLoomDevOverlay dylib build")?;
    let td_canon = fs::canonicalize(td.path()).unwrap_or_else(|_| td.path().to_path_buf());
    let obj_paths = compile_ios_c_objects(
        td.path(),
        &td_canon,
        &[(
            "xcloom_dev_overlay_bootstrap.c",
            XCLOOM_DEV_OVERLAY_BOOTSTRAP_C,
        )],
        true,
    )?;

    let swift_src = td_canon.join("XCLoomDevOverlay.swift");
    fs::write(&swift_src, XCLOOM_DEV_OVERLAY_SWIFT.as_bytes())?;

    let mod_canon =
        fs::canonicalize(kernel_module_dir).unwrap_or_else(|_| kernel_module_dir.to_path_buf());
    let install_name = format!("@executable_path/Frameworks/{XCLOOM_DEV_OVERLAY_DYLIB_NAME}");
    let mut swiftc = Command::new("/usr/bin/xcrun");
    swiftc.args([
        "--sdk",
        "iphoneos",
        "swiftc",
        "-swift-version",
        "6",
        "-target",
        "arm64-apple-ios17.0",
        "-DDEBUG",
        "-DXCLOOM_SEPARATE_OVERLAY_MODULE",
        "-emit-library",
        "-parse-as-library",
        "-module-name",
        "XCLoomDevOverlay",
        "-Osize",
    ]);
    add_swift_prefix_map_args(
        &mut swiftc,
        td.path(),
        &td_canon,
        XCLOOM_RUNTIME_PREFIX_MAP_DEST,
    );
    add_swift_prefix_map_args(
        &mut swiftc,
        kernel_module_dir,
        &mod_canon,
        "/xcloom-runtime-mod",
    );
    swiftc
        .arg("-I")
        .arg(&mod_canon)
        .args([
            "-Xlinker",
            "-install_name",
            "-Xlinker",
            &install_name,
            "-Xlinker",
            "-headerpad_max_install_names",
            "-lobjc",
            "-framework",
            "CoreFoundation",
            "-framework",
            "Foundation",
        ])
        .arg(&swift_src)
        .arg(kernel_dylib);
    for obj in &obj_paths {
        swiftc.arg(obj);
    }
    swiftc.arg("-o").arg(out);

    let swift_out = swiftc.output().context(
        "invoking xcrun --sdk iphoneos swiftc for XCLoomDevOverlay libXCLoomDevOverlay.dylib",
    )?;
    if !swift_out.status.success() {
        bail!(
            "compiling iphoneos XCLoomDevOverlay libXCLoomDevOverlay.dylib failed ({}): {}",
            swift_out.status,
            String::from_utf8_lossy(&swift_out.stderr).trim()
        );
    }
    finalize_compiled_ios_dylib(out, "io.xcloom.devoverlay.ios.arm64")
}

#[cfg(not(target_os = "macos"))]
pub fn compile_ios_dev_overlay_dylib(
    _out: &Path,
    _kernel_dylib: &Path,
    _kernel_module_dir: &Path,
) -> Result<CompiledDeviceHotAgentDylib> {
    bail!(
        "XCLOOM-BRANCH-PLATFORM-UNSUPPORTED: compiling 'ios' libXCLoomDevOverlay.dylib requires macOS with xcrun --sdk iphoneos swiftc"
    )
}

/// Compile `libXCLoomHotKernel.dylib` and, when `overlay_out` is `Some`, also compile
/// `libXCLoomDevOverlay.dylib` linked dynamically against it.
pub fn compile_ios_hot_runtime_dylibs(
    kernel_out: &Path,
    overlay_out: Option<&Path>,
    extra_c_sources: &[(&str, &str)],
) -> Result<(
    CompiledDeviceHotAgentDylib,
    Option<CompiledDeviceHotAgentDylib>,
)> {
    if let Some(ov_out) = overlay_out {
        let mod_td = tempfile::tempdir().context("creating swiftmodule dir for XCLoomHotKernel")?;
        let kernel =
            compile_ios_hot_kernel_dylib(kernel_out, Some(mod_td.path()), extra_c_sources)?;
        let overlay = compile_ios_dev_overlay_dylib(ov_out, kernel_out, mod_td.path())?;
        Ok((kernel, Some(overlay)))
    } else {
        let kernel = compile_ios_hot_kernel_dylib(kernel_out, None, extra_c_sources)?;
        Ok((kernel, None))
    }
}

/// Writes the `XCLoomDeviceRunner` Xcode project: a host app, the XCTest UI runner (persistent
/// HTTP/1.1 keep-alive, single-roundtrip `POST /xcloom/act` returning the `@eN` tree, WebDriverAgent
/// endpoint compatibility), Debug and Release configurations and a shared test scheme.
pub fn export_xctest_runner_project(
    out_dir: &Path,
    bundle_id_prefix: &str,
    team_id: &str,
) -> Result<ExportedRunnerProject> {
    let prefix = bundle_id_prefix.trim().trim_end_matches('.');
    if prefix.is_empty()
        || !prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("bundle_id_prefix must be a valid reverse-DNS identifier (e.g. 'dev.xcloom')");
    }
    let clean_team = team_id.trim();
    if !clean_team.is_empty() && !clean_team.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("team_id must be alphanumeric");
    }
    let host_bundle_id = format!("{prefix}.XCLoomDeviceRunnerHost");
    let runner_bundle_id = format!("{prefix}.XCLoomDeviceRunnerUITests");

    let host_dir = out_dir.join("XCLoomDeviceRunnerHost");
    let tests_dir = out_dir.join("XCLoomDeviceRunnerUITests");
    let xcodeproj_dir = out_dir.join("XCLoomDeviceRunner.xcodeproj");
    fs::create_dir_all(&host_dir)?;
    fs::create_dir_all(&tests_dir)?;
    fs::create_dir_all(&xcodeproj_dir)?;

    let host_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>$(EXECUTABLE_NAME)</string>
    <key>CFBundleIdentifier</key>
    <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
    <key>CFBundleName</key>
    <string>XCLoomDeviceRunnerHost</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>UIApplicationSceneManifest</key>
    <dict>
        <key>UIApplicationSupportsMultipleScenes</key>
        <true/>
        <key>UISceneConfigurations</key>
        <dict>
            <key>UIWindowSceneSessionRoleApplication</key>
            <array>
                <dict>
                    <key>UISceneConfigurationName</key>
                    <string>Default Configuration</string>
                    <key>UISceneDelegateClassName</key>
                    <string>$(PRODUCT_MODULE_NAME).XCLoomRunnerHostSceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#;
    fs::write(host_dir.join("Info.plist"), host_plist)?;

    let host_swift = r#"import UIKit

final class XCLoomRunnerHostSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: windowScene)
        win.rootViewController = UIViewController()
        win.makeKeyAndVisible()
        self.window = win
    }
}

@main
final class XCLoomRunnerHostAppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        #if DEBUG
        XCLoomHotAgent.shared.start()
        #endif
        return true
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(
            name: "Default Configuration",
            sessionRole: connectingSceneSession.role
        )
        cfg.delegateClass = XCLoomRunnerHostSceneDelegate.self
        return cfg
    }
}
"#;
    fs::write(host_dir.join("HostApp.swift"), host_swift)?;
    write_device_app_hot_agent_swift(&host_dir.join("XCLoomDeviceAppHotAgent.swift"))?;

    let tests_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>$(EXECUTABLE_NAME)</string>
    <key>CFBundleIdentifier</key>
    <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
    <key>CFBundleName</key>
    <string>XCLoomDeviceRunnerUITests</string>
    <key>CFBundlePackageType</key>
    <string>BNDL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
</dict>
</plist>
"#;
    fs::write(tests_dir.join("Info.plist"), tests_plist)?;

    let runner_swift_path = tests_dir.join("XCLoomDeviceRunnerTests.swift");
    fs::write(&runner_swift_path, XCLOOM_XCTEST_RUNNER_SWIFT)?;

    let pbxproj_path = xcodeproj_dir.join("project.pbxproj");
    let pbxproj = render_runner_pbxproj(&host_bundle_id, &runner_bundle_id, team_id.trim());
    fs::write(&pbxproj_path, pbxproj)?;
    let schemes_dir = xcodeproj_dir.join("xcshareddata").join("xcschemes");
    fs::create_dir_all(&schemes_dir)?;
    fs::write(
        schemes_dir.join("XCLoomDeviceRunnerUITests.xcscheme"),
        render_runner_scheme(),
    )?;

    Ok(ExportedRunnerProject {
        root_dir: out_dir.to_path_buf(),
        xcodeproj_path: pbxproj_path,
        runner_swift_path,
        scheme: "XCLoomDeviceRunnerUITests".to_string(),
        bundle_id: runner_bundle_id,
    })
}

/// Write the embeddable in-process target-app `XCLoomDeviceAppHotAgent.swift` source file so Debug
/// apps (`get-task-allow = true`) can accept `<250ms` signed `.dylib` hot-reloads (`POST /reload_dylib`)
/// inside the target app's own address space and report real `CADisplayLink` FPS + `phys_footprint`!
pub fn write_device_app_hot_agent_swift(out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT)
        .with_context(|| format!("writing {}", out_path.display()))?;
    Ok(())
}

/// Where `export_device_hot_agent` wrote the in-app agent.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExportedHotAgent {
    /// `spm` (local Swift package) or `file` (single source file to add to the app target).
    pub format: String,
    pub root_dir: std::path::PathBuf,
    pub swift_path: std::path::PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_swift: Option<std::path::PathBuf>,
}

/// `Package.swift` of the exported `XCLoomHotAgent` local package. `DEBUG` is defined only for the
/// debug configuration, so Release builds of the app compile the agent to nothing.
pub const XCLOOM_HOT_AGENT_PACKAGE_SWIFT: &str = r#"// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "XCLoomHotAgent",
    platforms: [.iOS(.v17), .macOS(.v14), .tvOS(.v17), .visionOS(.v1)],
    products: [
        .library(name: "XCLoomHotAgent", targets: ["XCLoomHotAgent"])
    ],
    targets: [
        .target(
            name: "XCLoomHotAgent",
            path: "Sources/XCLoomHotAgent",
            swiftSettings: [.define("DEBUG", .when(configuration: .debug))]
        )
    ]
)
"#;

/// Export the in-app hot-reload agent for physical-device / tunnel development.
///
/// - `as_swift_package = true`: `<out_dir>/XCLoomHotAgent/{Package.swift, Sources/XCLoomHotAgent/XCLoomDeviceAppHotAgent.swift}`
///   (add it in Xcode as a local package, link it to the app target);
/// - `false`: `<out_dir>/XCLoomDeviceAppHotAgent.swift` (add the file to the app target).
///
/// The whole source is wrapped in `#if DEBUG`; the app calls `XCLoomHotAgent.shared.start()` (and
/// optionally `handlePairingURL(_:)`) from `#if DEBUG` code only.
pub fn export_device_hot_agent(out_dir: &Path, as_swift_package: bool) -> Result<ExportedHotAgent> {
    if out_dir.as_os_str().is_empty() {
        bail!("output directory must not be empty");
    }
    if let Ok(meta) = fs::symlink_metadata(out_dir)
        && meta.file_type().is_symlink()
    {
        bail!("refusing symlinked output directory {}", out_dir.display());
    }
    if as_swift_package {
        let root = out_dir.join("XCLoomHotAgent");
        let src_dir = root.join("Sources").join("XCLoomHotAgent");
        fs::create_dir_all(&src_dir).with_context(|| format!("creating {}", src_dir.display()))?;
        let package_swift = root.join("Package.swift");
        fs::write(&package_swift, XCLOOM_HOT_AGENT_PACKAGE_SWIFT)
            .with_context(|| format!("writing {}", package_swift.display()))?;
        let swift_path = src_dir.join("XCLoomDeviceAppHotAgent.swift");
        write_device_app_hot_agent_swift(&swift_path)?;
        Ok(ExportedHotAgent {
            format: "spm".into(),
            root_dir: root,
            swift_path,
            package_swift: Some(package_swift),
        })
    } else {
        let swift_path = out_dir.join("XCLoomDeviceAppHotAgent.swift");
        write_device_app_hot_agent_swift(&swift_path)?;
        Ok(ExportedHotAgent {
            format: "file".into(),
            root_dir: out_dir.to_path_buf(),
            swift_path,
            package_swift: None,
        })
    }
}

// The kernel and overlay Swift sources are embedded exactly once: `XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT`
// holds the only copy, and the kernel and overlay statics are slices of it. These macros list the
// runtime files of each half; `KERNEL_SWIFT_LEN` only measures the kernel half at compile time and
// leaves no bytes in the binary. They are `static`s, not `const`s, so a crate that reads them links
// to this crate's copy instead of emitting its own.
macro_rules! hot_kernel_core_swift_sources {
    () => {
        concat!(
            include_str!("../../runtime/hot_agent_core.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_kernel_state.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_crash_recorder.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_branches.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_tunnel_lifecycle.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_link.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_e2ee_client.swift"),
        )
    };
}

macro_rules! hot_kernel_swift_sources {
    () => {
        concat!(
            include_str!("../../runtime/hot_agent_core.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_kernel_state.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_crash_recorder.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_branches.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_tunnel_lifecycle.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_link.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_e2ee_client.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_resource_manifest.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_resource_router.swift"),
        )
    };
}

macro_rules! dev_overlay_swift_sources {
    () => {
        concat!(
            include_str!("../../runtime/hot_agent_edge_handle.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_dev_style.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_dev_overlay.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_dev_controller.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_dev_sheets.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_dev_pin.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_dev_pin_queue.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_bento_ui.swift"),
            "\n",
            include_str!("../../runtime/hot_agent_pair_code.swift"),
        )
    };
}

const KERNEL_CORE_SWIFT_LEN: usize = hot_kernel_core_swift_sources!().len();
const KERNEL_SWIFT_LEN: usize = hot_kernel_swift_sources!().len();

/// Single-module Swift hot-reload agent (`#if DEBUG`): the kernel, a newline, then the overlay.
/// Written as one file by `xcloom device export-agent` and the device runner host app, and
/// compiled as one module by the macOS oracle harnesses. The only embedded copy of the runtime
/// Swift sources; [`XCLOOM_HOT_KERNEL_SWIFT`], [`XCLOOM_HOT_RESOURCE_ROUTER_SWIFT`], and
/// [`XCLOOM_DEV_OVERLAY_SWIFT`] point into it.
pub static XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT: &str = concat!(
    hot_kernel_swift_sources!(),
    "\n",
    dev_overlay_swift_sources!()
);

/// Minimal zero-UI Swift hot-reload kernel (`#if DEBUG`) compiled into `libXCLoomHotKernel.dylib`.
/// Contains E2EE tunnel client, level-triggered `DeviceState` sync, persistent ordered patch chain
/// with 3-strike crash guard, C-1 `XCLoomResourceRouter`, background `dlopen` + bounded main-queue
/// rebind, and direct `itms-services://` OTA handoff. Contains ZERO `UIWindow`, ZERO
/// `CADisplayLink`, and ZERO `URLSession`/`sendEvent` swizzling.
pub static XCLOOM_HOT_KERNEL_SWIFT: &str = XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT
    .split_at(KERNEL_SWIFT_LEN)
    .0;

/// Standalone C-1 `XCLoomResourceRouter` + Manifest v1 validator/codec slice of
/// [`XCLOOM_HOT_KERNEL_SWIFT`] (zero duplicate bytes in the binary), shared by simulator
/// `libXCLoomHotAgent.dylib` and cross-language contract oracles.
pub static XCLOOM_HOT_RESOURCE_ROUTER_SWIFT: &str = XCLOOM_HOT_KERNEL_SWIFT
    .split_at(KERNEL_CORE_SWIFT_LEN + 1)
    .1;

/// Optional interactive `.dev` overlay (`#if DEBUG`) compiled into `libXCLoomDevOverlay.dylib`
/// (omitted completely under `--no-overlay`): edge handle, Compare, Circle & Pin, Bento UI,
/// non-blocking compile-error capsule, and opt-in `URLSession` rewrite/recorder hooks.
pub static XCLOOM_DEV_OVERLAY_SWIFT: &str = XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT
    .split_at(KERNEL_SWIFT_LEN + 1)
    .1;

mod xctest_runner;
pub use xctest_runner::{render_runner_pbxproj, render_runner_scheme, XCLOOM_XCTEST_RUNNER_SWIFT};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod uicontrol_actions_tests;
