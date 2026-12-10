#!/usr/bin/env bash
# Build, leak-check, verify, and archive the prebuilt arm64-apple-ios17.0 XCLoom device preview
# runtime bundle (`libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib` + `manifest.json`) for
# Mac-less static device preview packaging on Linux and macOS.
#
# Thin wrapper over the single Rust build implementation (`xcloom branch build-runtime --platform
# ios-bundle`), adding toolchain floor enforcement, build-host path leak verification, atomic
# output promotion, and deterministic tarball packaging.
#
# Usage:
#   bash scripts/build-prebuilt-runtime.sh [--out-dir <DIR>] [--tarball <PATH>] [--xcloom-bin <BIN>]
#   bash scripts/build-prebuilt-runtime.sh --verify-only <DIR>
#   bash scripts/build-prebuilt-runtime.sh --print-source-sha256
#
# Build requirements (macOS):
#   - Xcode / Command Line Tools with `xcrun --sdk iphoneos`
#   - Swift >= 6.4.1 (override floor with --min-swift)
#   - iPhoneOS SDK >= 27.1 (override floor with --min-sdk)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

exec python3 -I - "${REPO_ROOT}" "$@" <<'PY'
import argparse
import gzip
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_FILENAME = "manifest.json"
HOT_KERNEL_NAME = "libXCLoomHotKernel.dylib"
DEV_OVERLAY_NAME = "libXCLoomDevOverlay.dylib"
MIN_IOS = "17.0"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_version_tuple(raw: str) -> tuple[int, int, int]:
    if not isinstance(raw, str):
        raise ValueError(f"invalid version string: {raw!r}")
    cleaned = raw.strip()
    parts = cleaned.split(".")
    if not cleaned or len(parts) > 3 or any(not (p and p.isascii() and p.isdigit()) for p in parts):
        raise ValueError(f"invalid version string: {raw!r}")
    nums = [int(p) for p in parts]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def run_checked(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout.strip()}\n"
            f"stderr:\n{proc.stderr.strip()}"
        )
    return proc


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def extract_raw_const(mod_rs_text: str, const_name: str) -> str:
    m = re.search(rf'pub const {re.escape(const_name)}: &str = r#"(.*?)"#;', mod_rs_text, re.S)
    if not m:
        raise RuntimeError(f"could not locate const {const_name} in device_agent_sources/mod.rs")
    return m.group(1)


def extract_macro_runtime_files(mod_rs_text: str, macro_name: str) -> list[str]:
    m = re.search(rf"macro_rules! {re.escape(macro_name)} \{{(.*?)\n\}}", mod_rs_text, re.S)
    if not m:
        raise RuntimeError(f"could not locate macro {macro_name} in device_agent_sources/mod.rs")
    files = re.findall(r'include_str!\("../../runtime/([^"]+)"\)', m.group(1))
    if not files:
        raise RuntimeError(f"macro {macro_name} listed zero runtime Swift files")
    return files


def compute_repo_runtime_source_sha256(repo_root: Path) -> str:
    mod_rs_path = repo_root / "crates/xcloom-sim/src/device_agent_sources/mod.rs"
    runtime_dir = repo_root / "crates/xcloom-sim/runtime"
    branch_c_path = repo_root / "crates/xcloom-branches/runtime/branch_runtime.c"
    mod_rs_text = mod_rs_path.read_text(encoding="utf-8")

    kernel_swift_files = extract_macro_runtime_files(mod_rs_text, "hot_kernel_swift_sources")
    overlay_swift_files = extract_macro_runtime_files(mod_rs_text, "dev_overlay_swift_sources")
    kernel_swift = "\n".join((runtime_dir / f).read_text(encoding="utf-8") for f in kernel_swift_files)
    overlay_swift = "\n".join((runtime_dir / f).read_text(encoding="utf-8") for f in overlay_swift_files)
    bootstrap_c = extract_raw_const(mod_rs_text, "XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C")
    overlay_bootstrap_c = extract_raw_const(mod_rs_text, "XCLOOM_DEV_OVERLAY_BOOTSTRAP_C")
    crash_c = (runtime_dir / "xcloom_crash_recorder.c").read_text(encoding="utf-8")
    branch_c = branch_c_path.read_text(encoding="utf-8")

    h = hashlib.sha256()
    h.update(b"xcloom-ios-runtime-sources-v1\0")
    h.update(kernel_swift.encode("utf-8"))
    h.update(b"\0")
    h.update(bootstrap_c.encode("utf-8"))
    h.update(b"\0")
    h.update(crash_c.encode("utf-8"))
    h.update(b"\0")
    h.update(branch_c.encode("utf-8"))
    h.update(b"\0")
    h.update(overlay_swift.encode("utf-8"))
    h.update(b"\0")
    h.update(overlay_bootstrap_c.encode("utf-8"))
    return h.hexdigest()


def verify_manifest_dir(runtime_dir: Path, expected_source_sha256: str | None) -> dict:
    if runtime_dir.is_symlink() or not runtime_dir.is_dir():
        raise RuntimeError(f"prebuilt runtime directory is missing or invalid: {runtime_dir}")
    manifest_path = runtime_dir / MANIFEST_FILENAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise RuntimeError(f"missing {MANIFEST_FILENAME} in {runtime_dir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise RuntimeError("manifest JSON root must be an object")

    schema_ver = manifest.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != MANIFEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"unsupported schema_version {schema_ver!r} (expected {MANIFEST_SCHEMA_VERSION})"
        )
    if manifest.get("arch") != "arm64":
        raise RuntimeError(f"unsupported arch {manifest.get('arch')!r} (expected 'arm64')")
    swift_version = manifest.get("swift_version")
    if not isinstance(swift_version, str) or not swift_version.strip():
        raise RuntimeError("manifest missing swift_version")
    sdk_version = manifest.get("sdk_version")
    if not isinstance(sdk_version, str) or not sdk_version.strip():
        raise RuntimeError("manifest missing sdk_version")
    min_ios_raw = manifest.get("min_ios")
    if not isinstance(min_ios_raw, str) or not min_ios_raw.strip():
        raise RuntimeError("manifest missing min_ios")
    min_ios = min_ios_raw.strip()
    if parse_version_tuple(min_ios) < parse_version_tuple(MIN_IOS):
        raise RuntimeError(f"manifest min_ios {min_ios!r} is below {MIN_IOS}")

    src_sha = manifest.get("source_sha256")
    if not isinstance(src_sha, str) or not SHA256_RE.match(src_sha):
        raise RuntimeError(f"manifest missing or invalid source_sha256: {src_sha!r}")
    if expected_source_sha256 is not None and src_sha != expected_source_sha256:
        raise RuntimeError(
            f"manifest source_sha256 mismatch: expected {expected_source_sha256}, got {src_sha}"
        )

    for key, expected_name in (("kernel", HOT_KERNEL_NAME), ("overlay", DEV_OVERLAY_NAME)):
        entry = manifest.get(key)
        if not isinstance(entry, dict):
            raise RuntimeError(f"manifest missing object entry '{key}'")
        if entry.get("filename") != expected_name:
            raise RuntimeError(
                f"manifest entry '{key}' filename {entry.get('filename')!r} != {expected_name!r}"
            )
        expected_sha = entry.get("sha256")
        expected_bytes = entry.get("bytes")
        if not isinstance(expected_sha, str) or not SHA256_RE.match(expected_sha):
            raise RuntimeError(f"manifest entry '{key}' has invalid sha256 {expected_sha!r}")
        if isinstance(expected_bytes, bool) or not isinstance(expected_bytes, int) or expected_bytes <= 0:
            raise RuntimeError(f"manifest entry '{key}' has invalid bytes {expected_bytes!r}")

        dylib_path = runtime_dir / expected_name
        if dylib_path.is_symlink() or not dylib_path.is_file():
            raise RuntimeError(f"missing or symlinked dylib: {dylib_path}")
        actual_sha, actual_bytes = sha256_file(dylib_path)
        if actual_bytes != expected_bytes:
            raise RuntimeError(
                f"{expected_name} size mismatch: expected {expected_bytes}, got {actual_bytes}"
            )
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"{expected_name} SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )

    print(
        f"verified {runtime_dir}: "
        f"swift={swift_version} sdk={sdk_version} min_ios={min_ios} "
        f"source_sha256={src_sha[:16]}... "
        f"kernel={manifest['kernel']['bytes']}B ({manifest['kernel']['sha256'][:16]}...) "
        f"overlay={manifest['overlay']['bytes']}B ({manifest['overlay']['sha256'][:16]}...)"
    )
    return manifest


def scan_dylib_for_host_leaks(
    repo_root: Path,
    dylib_path: Path,
    forbidden_tokens: list[str],
) -> None:
    checker = repo_root / "scripts/check-binary-host-paths.py"
    if checker.is_symlink() or not checker.is_file():
        raise RuntimeError(f"required host-path leak checker is missing: {checker}")
    run_checked([sys.executable, "-I", str(checker), str(dylib_path)])

    strings_proc = run_checked(["/usr/bin/strings", "-a", str(dylib_path)])
    lines = strings_proc.stdout.splitlines()
    if not lines:
        raise RuntimeError(f"strings -a produced 0 lines for {dylib_path}")

    hits: list[str] = []
    for line in lines:
        for tok in forbidden_tokens:
            if tok and tok in line:
                hits.append(f"{tok!r} in {line[:160]!r}")
    if hits:
        sample = "\n  ".join(hits[:20])
        raise RuntimeError(
            f"host-path leak check failed for {dylib_path.name} ({len(hits)} finding(s)):\n  {sample}"
        )
    print(f"strings leak check PASS: {dylib_path.name} ({len(lines)} lines scanned, 0 findings)")


def atomic_copy_file(src: Path, dst: Path, mode: int) -> None:
    if dst.is_symlink():
        raise RuntimeError(f"refusing atomic copy over symlink target: {dst}")
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    try:
        data = src.read_bytes()
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, dst)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def write_deterministic_tarball(stage_dir: Path, tarball: Path) -> None:
    if tarball.is_symlink():
        raise RuntimeError(f"refusing to write tarball over symlink: {tarball}")
    tarball.parent.mkdir(parents=True, exist_ok=True)
    tmp = tarball.parent / f".{tarball.name}.{os.getpid()}.tmp"
    members = sorted([HOT_KERNEL_NAME, DEV_OVERLAY_NAME, MANIFEST_FILENAME])
    try:
        with open(tmp, "wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                    for fname in members:
                        fpath = stage_dir / fname
                        arcname = f"runtime/ios/{fname}"
                        ti = tf.gettarinfo(str(fpath), arcname=arcname)
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = 0
                        ti.mode = 0o755 if fname.endswith(".dylib") else 0o644
                        with fpath.open("rb") as member_fh:
                            tf.addfile(ti, member_fh)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        os.replace(tmp, tarball)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def build_runtime(
    repo_root: Path,
    out_dir: Path,
    tarball: Path | None,
    xcloom_bin: Path | None,
    min_swift: str,
    min_sdk: str,
) -> None:
    if sys.platform != "darwin":
        raise RuntimeError("building prebuilt iphoneos runtime dylibs requires macOS with Xcode")

    if os.environ.get("XCLOOM_REPRO_IOS_STATICLIB", "").strip():
        raise RuntimeError(
            "XCLOOM-PREBUILT-RUNTIME-INVALID: refusing to build distributable prebuilt runtime "
            "while XCLOOM_REPRO_IOS_STATICLIB is set; unset it and retry"
        )

    if out_dir.is_symlink():
        raise RuntimeError(f"refusing symlinked output directory: {out_dir}")
    if out_dir.exists() and not out_dir.is_dir():
        raise RuntimeError(f"output path exists and is not a directory: {out_dir}")

    expected_src_sha = compute_repo_runtime_source_sha256(repo_root)

    with tempfile.TemporaryDirectory(prefix="xcloom-prebuilt-rt-") as td_raw_str:
        td_raw = Path(td_raw_str)
        td_canon = td_raw.resolve()
        stage_dir = td_canon / "runtime-ios"

        if xcloom_bin is not None:
            if xcloom_bin.is_symlink() or not xcloom_bin.is_file():
                raise RuntimeError(f"--xcloom-bin is not a regular file: {xcloom_bin}")
            cmd = [
                str(xcloom_bin.resolve()),
                "branch",
                "build-runtime",
                "--platform",
                "ios-bundle",
                "--out",
                str(stage_dir),
                "--json",
            ]
        else:
            cmd = [
                "cargo",
                "run",
                "--no-default-features",
                "--locked",
                "--bin",
                "xcloom",
                "--",
                "branch",
                "build-runtime",
                "--platform",
                "ios-bundle",
                "--out",
                str(stage_dir),
                "--json",
            ]

        proc = run_checked(cmd, cwd=repo_root)
        stdout = proc.stdout.strip()
        if not stdout:
            raise RuntimeError("xcloom branch build-runtime --platform ios-bundle produced empty stdout")
        report = json.loads(stdout)
        if not isinstance(report, dict) or report.get("ok") is not True:
            raise RuntimeError(f"xcloom branch build-runtime returned unexpected payload: {report!r}")

        swift_version = str(report.get("swift_version", "")).strip()
        sdk_version = str(report.get("sdk_version", "")).strip()
        if parse_version_tuple(swift_version) < parse_version_tuple(min_swift):
            raise RuntimeError(
                f"Swift {swift_version} is below required minimum {min_swift}"
            )
        if parse_version_tuple(sdk_version) < parse_version_tuple(min_sdk):
            raise RuntimeError(
                f"iPhoneOS SDK {sdk_version} is below required minimum {min_sdk}"
            )

        verify_manifest_dir(stage_dir, expected_source_sha256=expected_src_sha)

        hostname = ""
        try:
            hostname = socket.gethostname().strip()
        except OSError:
            hostname = ""
        forbidden = [
            "/Users/",
            "/Volumes/",
            "/var/folders/",
            "/private/var/folders/",
            str(repo_root),
            str(repo_root.resolve()),
            str(td_raw),
            str(td_canon),
        ]
        if hostname:
            forbidden.append(hostname)

        scan_dylib_for_host_leaks(repo_root, stage_dir / HOT_KERNEL_NAME, forbidden)
        scan_dylib_for_host_leaks(repo_root, stage_dir / DEV_OVERLAY_NAME, forbidden)

        # Promote verified outputs atomically into out_dir only after all checks pass.
        out_dir.mkdir(parents=True, exist_ok=True)
        if out_dir.is_symlink() or not out_dir.is_dir():
            raise RuntimeError(f"output directory became invalid before publish: {out_dir}")
        atomic_copy_file(stage_dir / HOT_KERNEL_NAME, out_dir / HOT_KERNEL_NAME, 0o755)
        atomic_copy_file(stage_dir / DEV_OVERLAY_NAME, out_dir / DEV_OVERLAY_NAME, 0o755)
        atomic_copy_file(stage_dir / MANIFEST_FILENAME, out_dir / MANIFEST_FILENAME, 0o644)
        verify_manifest_dir(out_dir, expected_source_sha256=expected_src_sha)

        if tarball is not None:
            write_deterministic_tarball(out_dir, tarball)
            tar_sha, tar_bytes = sha256_file(tarball)
            print(f"packed {tarball} ({tar_bytes} bytes, sha256={tar_sha})")


def main() -> int:
    repo_root = Path(sys.argv[1]).resolve()
    parser = argparse.ArgumentParser(
        description="Build or verify prebuilt arm64-apple-ios17.0 XCLoom split preview runtime dylibs."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("dist-runtime-ios"),
        help="Output directory for compiled dylibs and manifest.json",
    )
    parser.add_argument(
        "--tarball",
        type=Path,
        default=None,
        help="Optional output .tar.gz path containing runtime/ios/{libXCLoomHotKernel.dylib,libXCLoomDevOverlay.dylib,manifest.json}",
    )
    parser.add_argument(
        "--xcloom-bin",
        type=Path,
        default=None,
        help="Optional prebuilt xcloom binary path (defaults to `cargo run --no-default-features --locked --bin xcloom --`)",
    )
    parser.add_argument(
        "--min-swift",
        default="6.4.1",
        help="Minimum required Swift compiler version (default: 6.4.1)",
    )
    parser.add_argument(
        "--min-sdk",
        default="27.1",
        help="Minimum required iPhoneOS SDK version (default: 27.1)",
    )
    parser.add_argument(
        "--verify-only",
        type=Path,
        default=None,
        help="Verify an existing prebuilt runtime directory (manifest schema, SHA-256, source_sha256) without compiling",
    )
    parser.add_argument(
        "--print-source-sha256",
        action="store_true",
        help="Print the canonical SHA-256 over all embedded iOS runtime sources and exit",
    )
    args = parser.parse_args(sys.argv[2:])

    if args.print_source_sha256:
        print(compute_repo_runtime_source_sha256(repo_root))
        return 0

    if args.verify_only is not None:
        expected_src_sha = compute_repo_runtime_source_sha256(repo_root)
        verify_manifest_dir(args.verify_only, expected_source_sha256=expected_src_sha)
        return 0

    build_runtime(
        repo_root=repo_root,
        out_dir=args.out_dir,
        tarball=args.tarball,
        xcloom_bin=args.xcloom_bin,
        min_swift=args.min_swift,
        min_sdk=args.min_sdk,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
PY
