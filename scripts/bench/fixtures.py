#!/usr/bin/env python3
"""Deterministic benchmark fixture generator for scripts/bench/*.sh.

Subcommands (all sizes are printed so the ledger can quote them):

  archive --out X.xcarchive [--nested 26] [--main-blob-mb 30] [--fw-blob-mb 1]
          [--resources-mb 24]
      An iOS-layout .xcarchive whose app has `--nested` nested bundles (half
      PlugIns/*.appex, half Frameworks/*.framework). Every bundle carries a
      real arm64 Mach-O compiled with `xcrun -sdk iphoneos clang`; payload
      bytes are embedded into the Mach-O with `-sectcreate` (so the signer has
      to page-hash them) plus loose resource files. Payload is half seeded
      pseudo-random (incompressible) and half repetitive text (compressible).

  dsym --out DIR [--functions 280000] [--files 96] [--addresses 64]
      A macOS arm64 executable compiled with `-g -O0` from generated C, its
      `.dSYM` (dsymutil), and `addrs.txt` with `--addresses` function
      addresses (+4) picked evenly from the symbol table.

  repo --out DIR [--files 4953] [--mb 78]
      A git repository with `--files` files totalling about `--mb` MB (mostly
      small text files plus a few large binaries), committed once.
"""
import argparse
import os
import plistlib
import random
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

MB = 1024 * 1024


def payload(nbytes: int, seed: int) -> bytes:
    rng = random.Random(seed)
    half = nbytes // 2
    rand = rng.randbytes(half)
    line = b"let value = computeLayout(width: 393, height: 852, scale: 3.0) // padding\n"
    text = (line * (half // len(line) + 1))[: nbytes - half]
    return rand + text


def run(cmd, **kw):
    subprocess.run(cmd, check=True, **kw)


def write_plist(path, obj):
    with open(path, "wb") as f:
        plistlib.dump(obj, f)


def ios_clang():
    return ["xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64", "-miphoneos-version-min=17.0", "-O1"]


def build_macho(out_path, kind, blob_path, scratch, install_name=None):
    src = os.path.join(scratch, os.path.basename(out_path) + ".c")
    with open(src, "w") as f:
        if kind == "exe":
            f.write("int main(void) { return 0; }\n")
        else:
            f.write("int xcbench_symbol(int x) { return x * 3 + 1; }\n")
    cmd = ios_clang() + [src, "-o", out_path, "-Wl,-headerpad,0x1000"]
    if blob_path:
        cmd += ["-Wl,-sectcreate,__DATA,__xcbench," + blob_path]
    if kind == "dylib":
        cmd += ["-dynamiclib", "-install_name", install_name]
    run(cmd)


def gen_archive(a):
    root = a.out
    if os.path.exists(root):
        shutil.rmtree(root)
    scratch = root + ".scratch"
    os.makedirs(scratch, exist_ok=True)
    app = os.path.join(root, "Products", "Applications", "Bench.app")
    os.makedirs(app)
    os.makedirs(os.path.join(root, "dSYMs"))
    base_id = "com.example.xcbench"
    jobs = []

    def blob(name, mb, seed):
        p = os.path.join(scratch, name + ".bin")
        with open(p, "wb") as f:
            f.write(payload(int(mb * MB), seed))
        return p

    def info(path, ident, exe, ptype, extra=None):
        d = {
            "CFBundleIdentifier": ident,
            "CFBundleExecutable": exe,
            "CFBundleName": exe,
            "CFBundlePackageType": ptype,
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
            "MinimumOSVersion": "17.0",
            "CFBundleSupportedPlatforms": ["iPhoneOS"],
            "UIDeviceFamily": [1, 2],
        }
        d.update(extra or {})
        write_plist(os.path.join(path, "Info.plist"), d)

    info(app, base_id, "Bench", "APPL")
    jobs.append((os.path.join(app, "Bench"), "exe", blob("main", a.main_blob_mb, 1), None))
    n_ext = a.nested // 2
    n_fw = a.nested - n_ext
    for i in range(n_ext):
        d = os.path.join(app, "PlugIns", f"Ext{i:02d}.appex")
        os.makedirs(d)
        info(d, f"{base_id}.ext{i:02d}", f"Ext{i:02d}", "XPC!",
             {"NSExtension": {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"}})
        jobs.append((os.path.join(d, f"Ext{i:02d}"), "exe", blob(f"ext{i}", a.fw_blob_mb, 100 + i), None))
    for i in range(n_fw):
        d = os.path.join(app, "Frameworks", f"Fw{i:02d}.framework")
        os.makedirs(d)
        info(d, f"{base_id}.fw{i:02d}", f"Fw{i:02d}", "FMWK")
        jobs.append((os.path.join(d, f"Fw{i:02d}"), "dylib", blob(f"fw{i}", a.fw_blob_mb, 200 + i),
                     f"@rpath/Fw{i:02d}.framework/Fw{i:02d}"))
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
        list(ex.map(lambda j: build_macho(j[0], j[1], j[2], scratch, j[3]), jobs))
    # Not "Resources": a top-level Resources/ makes CoreFoundation treat the
    # bundle as a v1 (Resources/Info.plist) layout, which iOS apps never use.
    res = os.path.join(app, "Assets")
    os.makedirs(res)
    per = 4
    for i in range(per):
        with open(os.path.join(res, f"asset{i}.bin"), "wb") as f:
            f.write(payload(int(a.resources_mb * MB / per), 300 + i))
    write_plist(os.path.join(root, "Info.plist"), {
        "ArchiveVersion": 2, "Name": "Bench", "SchemeName": "Bench",
        "ApplicationProperties": {
            "ApplicationPath": "Applications/Bench.app",
            "CFBundleIdentifier": base_id, "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1", "Architectures": ["arm64"],
        },
    })
    shutil.rmtree(scratch)
    total = sum(os.path.getsize(os.path.join(dp, fn)) for dp, _, fns in os.walk(app) for fn in fns)
    print(f"fixture archive: {root} app_bytes={total} ({total / 1e6:.1f} MB) nested_bundles={a.nested} "
          f"(appex={n_ext}, framework={n_fw}) main_blob_mb={a.main_blob_mb} fw_blob_mb={a.fw_blob_mb} "
          f"resources_mb={a.resources_mb}")


def gen_dsym(a):
    out = a.out
    os.makedirs(out, exist_ok=True)
    src_dir = os.path.join(out, "src")
    os.makedirs(src_dir, exist_ok=True)
    per_file = max(1, a.functions // a.files)
    objs = []

    def write_and_compile(fi):
        p = os.path.join(src_dir, f"unit{fi:03d}.c")
        with open(p, "w") as f:
            f.write("#include <stdint.h>\n")
            f.write(f"struct Rec{fi} {{ int64_t id; double score; const char *name; uint8_t flags[8]; }};\n")
            for k in range(per_file):
                n = fi * per_file + k
                f.write(
                    f"__attribute__((noinline)) int64_t xcbench_fn_{n}(int64_t a, struct Rec{fi} *r) {{\n"
                    f"  int64_t acc = a ^ {n};\n"
                    f"  for (int i = 0; i < 8; i++) {{ acc += r->flags[i] * (i + {k % 7 + 1}); }}\n"
                    f"  if (acc & 1) {{ r->score += (double)acc; }} else {{ r->id -= acc; }}\n"
                    f"  return acc + r->id;\n}}\n")
        o = p[:-2] + ".o"
        run(["clang", "-g", "-O0", "-c", p, "-o", o])
        return o

    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
        objs = list(ex.map(write_and_compile, range(a.files)))
    main_c = os.path.join(src_dir, "main.c")
    with open(main_c, "w") as f:
        f.write("int main(void) { return 0; }\n")
    main_o = main_c[:-2] + ".o"
    run(["clang", "-g", "-O0", "-c", main_c, "-o", main_o])
    exe = os.path.join(out, "BenchSym")
    run(["clang", "-g", "-O0", main_o] + objs + ["-o", exe])
    dsym = exe + ".dSYM"
    if os.path.exists(dsym):
        shutil.rmtree(dsym)
    run(["dsymutil", exe, "-o", dsym])
    nm = subprocess.run(["nm", "-n", exe], check=True, capture_output=True, text=True).stdout
    addrs = [int(l.split()[0], 16) for l in nm.splitlines()
             if " T _xcbench_fn_" in l]
    step = max(1, len(addrs) // a.addresses)
    picked = [hex(x + 4) for x in addrs[::step][: a.addresses]]
    with open(os.path.join(out, "addrs.txt"), "w") as f:
        f.write("\n".join(picked) + "\n")
    shutil.rmtree(src_dir)
    dsym_bytes = sum(os.path.getsize(os.path.join(dp, fn)) for dp, _, fns in os.walk(dsym) for fn in fns)
    print(f"fixture dsym: {dsym} dsym_bytes={dsym_bytes} ({dsym_bytes / 1e6:.1f} MB) functions={len(addrs)} "
          f"addresses={len(picked)}")


def gen_repo(a):
    out = a.out
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    rng = random.Random(7)
    target = int(a.mb * 1e6)
    n_big = 6
    big_each = int(target * 0.6) // n_big
    small_total = target - big_each * n_big
    n_small = a.files - n_big
    small_each = max(1, small_total // n_small)
    written = 0
    for i in range(n_small):
        d = os.path.join(out, "Sources", f"Module{i % 40:02d}", f"Feature{i % 13:02d}")
        os.makedirs(d, exist_ok=True)
        size = max(64, int(small_each * rng.uniform(0.5, 1.5)))
        body = (f"// File {i}\nimport SwiftUI\nstruct View{i}: View {{ var body: some View {{ Text(\"{i}\") }} }}\n"
                * (size // 80 + 1))[:size]
        with open(os.path.join(d, f"File{i:05d}.swift"), "w") as f:
            f.write(body)
        written += size
    for i in range(n_big):
        d = os.path.join(out, "Resources")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"blob{i}.bin"), "wb") as f:
            f.write(payload(big_each, 500 + i))
        written += big_each
    env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="bench", GIT_AUTHOR_EMAIL="bench@example.invalid",
               GIT_COMMITTER_NAME="bench", GIT_COMMITTER_EMAIL="bench@example.invalid",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
    run(["git", "init", "-q", "-b", "main", out], env=env)
    run(["git", "-C", out, "add", "-A"], env=env)
    run(["git", "-C", out, "commit", "-q", "-m", "fixture"], env=env)
    print(f"fixture repo: {out} files={a.files} bytes={written} ({written / 1e6:.1f} MB)")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("archive")
    p.add_argument("--out", required=True)
    p.add_argument("--nested", type=int, default=26)
    p.add_argument("--main-blob-mb", type=float, default=30)
    p.add_argument("--fw-blob-mb", type=float, default=1)
    p.add_argument("--resources-mb", type=float, default=24)
    p = sub.add_parser("dsym")
    p.add_argument("--out", required=True)
    p.add_argument("--functions", type=int, default=280000)
    p.add_argument("--files", type=int, default=96)
    p.add_argument("--addresses", type=int, default=64)
    p = sub.add_parser("repo")
    p.add_argument("--out", required=True)
    p.add_argument("--files", type=int, default=4953)
    p.add_argument("--mb", type=float, default=78)
    a = ap.parse_args()
    {"archive": gen_archive, "dsym": gen_dsym, "repo": gen_repo}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
