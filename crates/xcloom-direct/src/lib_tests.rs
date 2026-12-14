use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tempfile::TempDir;

pub(crate) struct SharedMockToolchain {
    _temp_dir: TempDir,
    pub swift_bin: PathBuf,
    #[allow(dead_code)]
    pub swiftc_bin: PathBuf,
}

pub(crate) fn enable_mock_logs(test_root: &Path) -> PathBuf {
    let log_dir = test_root.join(".xcloom_mock_logs");
    fs::create_dir_all(&log_dir).unwrap();
    log_dir
}

pub(crate) fn shared_mock_toolchain() -> &'static SharedMockToolchain {
    static SHARED: OnceLock<SharedMockToolchain> = OnceLock::new();
    SHARED.get_or_init(|| {
            let td = tempfile::tempdir().expect("create shared mock toolchain tempdir");
            let root = td.path();

            let driver = root.join("xcloom-direct-mock-driver.sh");
            const MOCK_DRIVER_SCRIPT: &str = r#"#!/bin/sh
tool="${0##*/}"
driver_self="$(readlink "$0" 2>/dev/null || printf '%s' "$0")"
case "$driver_self" in
  /*) ;;
  *) driver_self="${0%/*}/$driver_self" ;;
esac

find_log_dir() {
  d="$1"
  for _ in 1 2 3 4 5 6 7; do
    [ -z "$d" ] || [ "$d" = "/" ] || [ "$d" = "." ] && break
    if [ -d "$d/.xcloom_mock_logs" ]; then
      printf '%s' "$d/.xcloom_mock_logs"
      return 0
    fi
    parent="${d%/*}"
    [ "$parent" = "$d" ] && break
    d="$parent"
  done
  return 1
}

case "$tool" in
  swiftc)
    if [ "$1" = "--version" ]; then
      echo "Swift version 6.1"
      exit 0
    fi
    exit 0
    ;;
  swift)
    if [ "$1" = "--version" ]; then
      echo "Swift version 6.1"
      exit 0
    fi
    if [ "$1" = "package" ]; then
      all_pkg_args="$*"
      pkg=""
      while [ $# -gt 0 ]; do
        case "$1" in
          --package-path) pkg="$2"; shift 2 ;;
          *) shift ;;
        esac
      done
      if [ -n "$pkg" ]; then
        if logd="$(find_log_dir "$pkg")"; then
          echo "DUMP_PACKAGE ARGS=$all_pkg_args" >> "$logd/swift.log"
        fi
      fi
      if [ -n "$pkg" ] && [ -f "$pkg/.mock_dump_package.json" ]; then
        cat "$pkg/.mock_dump_package.json"
        exit 0
      fi
      exit 1
    fi
    all_args="$*"
    pkg=""
    scratch=""
    cfg="release"
    prod=""
    tgt=""
    build_sys=""
    show_bin=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --build-system) build_sys="$2"; shift 2 ;;
        --package-path) pkg="$2"; shift 2 ;;
        --scratch-path) scratch="$2"; shift 2 ;;
        -c) cfg="$2"; shift 2 ;;
        --product) prod="$2"; shift 2 ;;
        --target) tgt="$2"; shift 2 ;;
        --show-bin-path) show_bin=1; shift ;;
        *) shift ;;
      esac
    done
    probe_dir="${scratch:-$pkg}"
    if [ -n "$probe_dir" ]; then
      if logd="$(find_log_dir "$probe_dir")"; then
        echo "SDKROOT=${SDKROOT:-UNSET} IPHONEOS=${IPHONEOS_DEPLOYMENT_TARGET:-UNSET} CC=${CC:-UNSET} SWIFT_EXEC=${SWIFT_EXEC:-UNSET} ARGS=$all_args" >> "$logd/swift.log"
      fi
    fi
    if [ -n "$build_sys" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_unknown_build_system" ]; then
      echo "error: Unknown option '--build-system'" >&2
      exit 1
    fi
    if [ -n "$prod" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_no_macro_product" ]; then
      echo "error: no product named '$prod'" >&2
      exit 1
    fi
    if [ -n "$tgt" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_no_macro_target" ]; then
      echo "error: no target named '$tgt'" >&2
      exit 1
    fi
    if [ -n "$prod" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_swift64_missing_product" ]; then
      echo "error: Could not find target named '${prod}-product'" >&2
      exit 1
    fi
    bindir="$scratch/$cfg"
    if [ "$show_bin" = "1" ]; then
      echo "$bindir"
      exit 0
    fi
    mname="${prod:-$tgt}"
    if [ -n "$pkg" ] && [ -f "$pkg/.mock_emit_swiftbuild_layout" ]; then
      mkdir -p "$scratch/out/Products/Release"
      cp "$driver_self" "$scratch/out/Products/Release/${mname}"
      exit 0
    fi
    mkdir -p "$bindir"
    if [ -n "$pkg" ] && [ -f "$pkg/.mock_emit_wasm_macro" ]; then
      printf '\000asm\001\000\000\000' > "$bindir/${mname}.wasm"
    else
      cp "$driver_self" "$bindir/${mname}-tool"
    fi
    exit 0
    ;;
esac
exit 0
"#;

            xcloom_test_support::link_cached_immutable_stub(&driver, MOCK_DRIVER_SCRIPT);

            let link_tool = |dir: &Path, name: &str| -> PathBuf {
                fs::create_dir_all(dir).unwrap();
                let dst = dir.join(name);
                #[cfg(unix)]
                std::os::unix::fs::symlink(&driver, &dst).unwrap();
                #[cfg(not(unix))]
                fs::copy(&driver, &dst).unwrap();
                dst
            };

            let bin_dir = root.join("toolchain/usr/bin");
            fs::create_dir_all(root.join("toolchain/usr/lib/swift/host/plugins")).unwrap();
            let swift_bin = link_tool(&bin_dir, "swift");
            let swiftc_bin = link_tool(&bin_dir, "swiftc");

            SharedMockToolchain {
                _temp_dir: td,
                swift_bin,
                swiftc_bin,
            }
        })
}

/// Points `<base_dir>/module-cache` at the per-user shared SDK module cache so a real
/// `swiftc` fixture reuses prebuilt Foundation / XCTest / Testing modules instead of
/// rebuilding them cold. The build resolves the symlink when it canonicalizes its
/// module-cache path. When the shared cache is unavailable, the fixture keeps its own cache.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
pub(crate) fn share_sdk_module_cache(base_dir: &Path) {
    fs::create_dir_all(base_dir).unwrap();
    if let Some(shared) = xcloom_test_support::shared_module_cache_dir() {
        std::os::unix::fs::symlink(shared, base_dir.join("module-cache")).unwrap();
    }
}
