#!/usr/bin/env python3
"""Assets.car differential check: `xcrun actool` (oracle) vs `xcloom car compile`.

Input: any .xcassets directory. Both compilers build it; then Apple's own CoreUI loads every
asset from both catalogs (tools/coreui_dump.m) and the results are compared asset by asset
(pixels, slicing, colours, data), plus `xcrun assetutil --info` rendition keys and loose files.

If XCLoom rejects the whole catalog, every top-level asset is compiled on its own to find the
culprits (each one is a difference), and the comparison continues on the remaining assets.

Usage: car.py <path.xcassets> --work <dir> --log-dir <dir> [--platform ios] [--min 17.0]
              [--app-icon AppIcon] [--tag name]
"""
import argparse
import json
import math
import os
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402

PLATFORMS = {
    # xcloom name -> (actool --platform, target devices)
    "ios": ("iphoneos", ["iphone", "ipad"]),
    "macos": ("macosx", ["mac"]),
    "tvos": ("appletvos", ["tv"]),
    "watchos": ("watchos", ["watch"]),
    "visionos": ("xros", ["vision"]),
}

# assetutil fields that identify a rendition. DeploymentTarget is not part of the key because
# XCLoom does not emit that key dimension at all (compared once, in the header "Key Format").
KEY_FIELDS = ["AssetType", "Name", "Idiom", "Scale", "Appearance", "Localization",
              "PixelWidth", "PixelHeight", "Glyph Size", "Glyph Weight", "Sizes"]
# assetutil fields compared on renditions that exist on both sides.
VALUE_FIELDS = ["Encoding", "Colorspace", "ColorModel", "Opaque", "EdgeInsets", "Template Mode",
                "Color components", "Data Length", "UTI", "Preserved Vector Representation",
                "Baseline", "Capline", "Reference Point Size", "Available Sizes",
                "Glyph RenderingMode", "Template Version", "BitsPerComponent", "Icon Index"]
HEADER_FIELDS = ["Platform", "PlatformVersion", "Key Format", "Appearances", "Localizations",
                 "SchemaVersion", "StorageVersion"]
PIXEL_TOLERANCE = 2  # per 8-bit channel, see normalisation "car-pixel-tolerance"
RESAMPLE_PSNR_FLOOR = 25  # dB, only for loose icons both tools downscale from the 1024 master


def tool_path(work):
    """Build tools/coreui_dump.m once per work dir."""
    src = os.path.join(dtk.SUITE, "tools", "coreui_dump.m")
    out = os.path.join(work, "tools", "coreui_dump")
    if not os.path.exists(out) or os.path.getmtime(out) < os.path.getmtime(src):
        os.makedirs(os.path.dirname(out), exist_ok=True)
        dtk.run(["xcrun", "clang", "-fobjc-arc", "-O1", "-Wall", src, "-framework", "Foundation",
                 "-framework", "CoreGraphics", "-framework", "ImageIO", "-o", out], check=True)
    return out


def actool(rep, xcassets, out, platform, min_os, app_icon):
    os.makedirs(out, exist_ok=True)
    plat, devices = PLATFORMS[platform]
    cmd = ["xcrun", "actool", xcassets, "--compile", out, "--platform", plat,
           "--minimum-deployment-target", min_os, "--output-partial-info-plist",
           os.path.join(out, "partial-info.plist"), "--errors", "--warnings",
           "--output-format", "human-readable-text"]
    for d in devices:
        cmd += ["--target-device", d]
    if app_icon:
        cmd += ["--app-icon", app_icon]
    p = dtk.run(cmd, rep)
    has_car = os.path.exists(os.path.join(out, "Assets.car"))
    return p.returncode == 0, has_car, (p.err or p.out).strip()


def xcloom_compile(rep, xc, xcassets, out, platform, min_os, app_icon):
    os.makedirs(out, exist_ok=True)
    cmd = [xc, "car", "compile", xcassets, "--out", out, "--platform", platform,
           "--min-deployment-target", min_os]
    if app_icon:
        cmd += ["--app-icon", app_icon]
    p = dtk.run(cmd, rep)
    has_car = os.path.exists(os.path.join(out, "Assets.car"))
    return p.returncode == 0, has_car, (p.err or p.out).strip().splitlines()[-1:] or [""]


def top_level_assets(xcassets):
    return sorted(e for e in os.listdir(xcassets) if e != "Contents.json" and not e.startswith("."))


def make_catalog(src, dst, keep):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)
    if os.path.exists(os.path.join(src, "Contents.json")):
        shutil.copy2(os.path.join(src, "Contents.json"), dst)
    else:
        with open(os.path.join(dst, "Contents.json"), "w") as fh:
            json.dump({"info": {"author": "xcode", "version": 1}}, fh)
    for e in keep:
        s = os.path.join(src, e)
        if os.path.isdir(s):
            shutil.copytree(s, os.path.join(dst, e), symlinks=True)
        else:
            shutil.copy2(s, os.path.join(dst, e))


def assetutil(rep, car):
    p = dtk.run(["xcrun", "assetutil", "--info", car], rep)
    if p.returncode != 0:
        return None, (p.err or p.out).strip()
    try:
        return json.loads(p.out), None
    except ValueError as e:
        return None, "assetutil output is not JSON: %s" % e


def rkey(r):
    parts = []
    for f in KEY_FIELDS:
        if f in r:
            v = r[f]
            parts.append("%s=%s" % (f, json.dumps(v, sort_keys=True) if not isinstance(v, str) else v))
    return "|".join(parts)


def norm_value(field, v):
    if field == "Color components" and isinstance(v, list):
        return [round(x, 5) for x in v]
    if isinstance(v, float):
        return round(v, 4)
    if field == "Available Sizes" and isinstance(v, list):
        return sorted(v)
    return v


def compare_assetutil(rep, a, x):
    rep.normalize("car-assetutil-storage",
                  "assetutil fields that only describe storage are not compared: NameIdentifier, "
                  "SizeOnDisk, Compression, SHA1Digest of image payloads (they depend on the codec; "
                  "decoded pixels are compared through CoreUI instead), AssetStorageVersion, "
                  "Authoring Tool, MainVersion, Timestamp")
    rep.normalize("car-packed-atlas",
                  "actool's ZZZZPackedAsset-* atlas renditions are a storage optimisation; images "
                  "inside them still appear as their own Image renditions and are compared through "
                  "CoreUI, so the atlas entries themselves are excluded from the key comparison")
    ha, hx = a[0], x[0]
    for f in HEADER_FIELDS:
        va, vx = ha.get(f), hx.get(f)
        if isinstance(va, dict) and isinstance(vx, dict):
            va, vx = sorted(va), sorted(vx)
        rep.compare("header", f, va, vx)
    ra = {}
    for r in a[1:]:
        if str(r.get("Name", "")).startswith("ZZZZPackedAsset"):
            continue
        ra.setdefault(rkey(r), []).append(r)
    rx = {}
    for r in x[1:]:
        rx.setdefault(rkey(r), []).append(r)
    for k in sorted(set(ra) | set(rx)):
        if k not in rx:
            rep.diff("rendition " + k, "presence", "present", "missing",
                     "rendition %s" % ra[k][0].get("RenditionName", ""))
            continue
        if k not in ra:
            rep.diff("rendition " + k, "presence", "missing", "present",
                     "rendition %s" % rx[k][0].get("RenditionName", ""))
            continue
        if len(ra[k]) != len(rx[k]):
            rep.diff("rendition " + k, "count", len(ra[k]), len(rx[k]))
        r1, r2 = ra[k][0], rx[k][0]
        for f in VALUE_FIELDS:
            rep.compare("rendition " + k, f, norm_value(f, r1.get(f)), norm_value(f, r2.get(f)))
        if r1.get("AssetType") == "Data":
            rep.compare("rendition " + k, "SHA1Digest(data payload)", r1.get("SHA1Digest"),
                        r2.get("SHA1Digest"))


def read_px(path):
    with open(path, "rb") as fh:
        return fh.read()


def compare_pixels(rep, key, pa, px, base_a, base_x, resampled=False):
    """Compare two CoreUI renders. `resampled` marks outputs both tools derive by downscaling a
    larger master (loose AppIcon PNGs): there a filter difference is labelled separately, but
    only while the images stay close (PSNR >= RESAMPLE_PSNR_FLOOR); anything worse is a plain
    pixel difference."""
    if pa.get("width") != px.get("width") or pa.get("height") != px.get("height"):
        rep.diff(key, "pixel size", [pa.get("width"), pa.get("height")],
                 [px.get("width"), px.get("height")])
        return
    if pa.get("pixel_sha256") == px.get("pixel_sha256"):
        return
    if "pixels" not in pa or "pixels" not in px:
        rep.diff(key, "pixels", pa.get("pixel_sha256"), px.get("pixel_sha256"), "raw buffer missing")
        return
    ba = read_px(os.path.join(base_a, pa["pixels"]))
    bx = read_px(os.path.join(base_x, px["pixels"]))
    maxd, bad, sq = 0, 0, 0
    for i in range(0, min(len(ba), len(bx)), 4):
        ds = (abs(ba[i] - bx[i]), abs(ba[i + 1] - bx[i + 1]), abs(ba[i + 2] - bx[i + 2]),
              abs(ba[i + 3] - bx[i + 3]))
        d = max(ds)
        sq += ds[0] * ds[0] + ds[1] * ds[1] + ds[2] * ds[2] + ds[3] * ds[3]
        if d > maxd:
            maxd = d
        if d > PIXEL_TOLERANCE:
            bad += 1
    if bad:
        total = len(ba) // 4
        mse = sq / float(max(1, len(ba)))
        psnr = 99.0 if mse == 0 else 10.0 * math.log10(255.0 * 255.0 / mse)
        field = "pixels"
        if resampled and psnr >= RESAMPLE_PSNR_FLOOR:
            field = "pixels (downscaled from master, PSNR >= %d dB)" % RESAMPLE_PSNR_FLOOR
        rep.diff(key, field, "sha256=" + pa["pixel_sha256"][:16],
                 "sha256=" + px["pixel_sha256"][:16],
                 "%d/%d pixels differ by more than %d (max channel delta %d, PSNR %.1f dB); "
                 "PNGs: %s vs %s" % (
                     bad, total, PIXEL_TOLERANCE, maxd, psnr,
                     os.path.join(base_a, pa["pixels"].replace("px/", "png/").replace(".rgba", ".png")),
                     os.path.join(base_x, px["pixels"].replace("px/", "png/").replace(".rgba", ".png"))))


def compare_coreui(rep, da, dx, base_a, base_x):
    rep.normalize("car-pixel-tolerance",
                  "every image is decoded by CoreUI and drawn into 8-bit premultiplied sRGB RGBA; "
                  "channels may differ by at most %d/255 to absorb colour-matching rounding when the "
                  "two compilers store different (equivalent) colour spaces" % PIXEL_TOLERANCE)
    rep.normalize("car-color-rounding",
                  "named colours are compared after conversion to extended sRGB, rounded to 1e-3, "
                  "and by colour-space name")
    if dx.get("load_error"):
        rep.diff("catalog", "CoreUI load", "loaded", dx["load_error"])
        return
    ea = {k: v for k, v in da.get("enumerated", {}).items() if not k.startswith("ZZZZPackedAsset")}
    ex = dx.get("enumerated", {})
    for n in sorted(set(ea) | set(ex)):
        rep.compare("asset " + n, "CoreUI lookup classes", ea.get(n), ex.get(n))
    pa, px = da.get("probes", {}), dx.get("probes", {})
    for k in sorted(set(pa) | set(px)):
        a, x = pa.get(k), px.get(k)
        if x is None:
            rep.diff("probe " + k, "CoreUI lookup", "resolved", "nil (asset unreadable or dropped)")
            continue
        if a is None:
            rep.diff("probe " + k, "CoreUI lookup", "nil", "resolved (%s)" % x.get("class", x.get("kind")))
            continue
        if x.get("render_error") and not a.get("render_error"):
            rep.diff("probe " + k, "CoreUI render", "ok", x["render_error"])
            continue
        kind = a.get("kind")
        if kind in ("image", "vector", "glyph", "icon"):
            for f in ("class", "resizing_mode", "image_type", "edge_insets", "vector_based", "scale",
                      "pdf_media_box"):
                rep.compare("probe " + k, f, a.get(f), x.get(f))
            if "pixel_sha256" in a or "pixel_sha256" in x:
                compare_pixels(rep, "probe " + k, a, x, base_a, base_x)
        elif kind == "color":
            rep.compare("probe " + k, "colorspace", a.get("colorspace"), x.get("colorspace"))
            rep.compare("probe " + k, "extended_srgb", a.get("extended_srgb"), x.get("extended_srgb"))
        elif kind == "data":
            rep.compare("probe " + k, "data sha256", a.get("sha256"), x.get("sha256"))


def compare_loose_files(rep, tool, out_a, out_x, work):
    rep.normalize("car-loose-files",
                  "loose outputs next to Assets.car are compared by file name and decoded pixels; "
                  "actool's partial Info.plist has no XCLoom counterpart on the CLI and is not compared")
    la = sorted(f for f in os.listdir(out_a) if f not in ("Assets.car", "partial-info.plist"))
    lx = sorted(f for f in os.listdir(out_x) if f != "Assets.car")
    for f in sorted(set(la) | set(lx)):
        if f not in lx:
            rep.diff("loose " + f, "presence", "present", "missing")
        elif f not in la:
            rep.diff("loose " + f, "presence", "missing", "present")
        else:
            ra = json.loads(dtk.run([tool, "--image", os.path.join(out_a, f),
                                     os.path.join(work, "loose-apple")]).out or "{}")
            rx = json.loads(dtk.run([tool, "--image", os.path.join(out_x, f),
                                     os.path.join(work, "loose-xcloom")]).out or "{}")
            compare_pixels(rep, "loose " + f, ra, rx, os.path.join(work, "loose-apple"),
                           os.path.join(work, "loose-xcloom"), resampled=f.startswith("AppIcon"))


def is_actool_env_error(msg):
    """True when `xcrun actool` failed due to a missing/broken toolchain rather than catalog rejection."""
    low = (msg or "").lower()
    return (
        'unable to find utility "actool"' in low
        or "xcode-select: error" in low
        or "no developer tools were found" in low
    )


def handle_actool_rejection(rep, label, msg_a, ok_x, has_car_x, msg_x):
    """Record the outcome when `actool` rejects a catalog (`rc != 0`).

    - If `xcloom` succeeded (`rc == 0`), this is a real oracle-vs-xcloom mismatch (`rep.diff` -> FAIL).
    - If `xcloom` also rejected it (`rc != 0`), preserve non-PASS error handling without
      misclassifying it as a compiler mismatch (`differences` stays empty).
    """
    if ok_x:
        x_status = "ok (Assets.car present)" if has_car_x else "ok (no Assets.car)"
        rep.diff(
            label,
            "compile",
            "rejected by actool: " + msg_a[-300:],
            x_status,
            "actool rejected the catalog while xcloom accepted it",
        )
    else:
        x_msg = msg_x[0] if isinstance(msg_x, list) and msg_x else str(msg_x)
        rep.note("xcloom also rejected %s: %s" % (label, x_msg[-300:]))
        rep.error("both actool and xcloom rejected %s (oracle unusable): %s" % (label, msg_a[-300:]))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("xcassets")
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--platform", default="ios", choices=sorted(PLATFORMS))
    ap.add_argument("--min", default="17.0")
    ap.add_argument("--app-icon", default=None)
    ap.add_argument("--tag", default=None)
    args = ap.parse_args(argv)
    rep = dtk.Report("car", os.path.abspath(args.xcassets), args.log_dir, args.tag)
    if not dtk.platform_gate(rep):
        return rep.finish()
    xc = dtk.xcloom_bin()
    if not xc:
        rep.error("xcloom binary not found (set XCLOOM_BIN)")
        return rep.finish()
    if not dtk.require_tools(rep, ["xcrun", "/usr/bin/sips"]):
        return rep.finish()
    xcassets = os.path.abspath(args.xcassets)
    if not os.path.isdir(xcassets):
        rep.error("input is not a directory: %s" % xcassets)
        return rep.finish()
    work = os.path.abspath(args.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    app_icon = args.app_icon
    if app_icon is None:
        icons = [e[:-len(".appiconset")] for e in os.listdir(xcassets) if e.endswith(".appiconset")]
        app_icon = icons[0] if len(icons) == 1 else None
    try:
        tool = tool_path(work)
    except RuntimeError as e:
        rep.error("cannot build coreui_dump: %s" % e)
        return rep.finish()

    out_a, out_x = os.path.join(work, "apple"), os.path.join(work, "xcloom")
    ok_a, has_car_a, msg_a = actool(rep, xcassets, out_a, args.platform, args.min, app_icon)
    if not ok_a:
        if is_actool_env_error(msg_a):
            rep.error("actool unavailable (oracle unusable): %s" % msg_a[-300:])
            return rep.finish()
        ok_x, has_car_x, msg_x = xcloom_compile(rep, xc, xcassets, out_x, args.platform, args.min, app_icon)
        handle_actool_rejection(rep, "catalog", msg_a, ok_x, has_car_x, msg_x)
        return rep.finish()
    ok_x, has_car_x, msg_x = xcloom_compile(rep, xc, xcassets, out_x, args.platform, args.min, app_icon)
    if not has_car_a:
        if not ok_x:
            rep.diff("catalog", "compile", "ok (empty; no Assets.car)", "failed: " + msg_x[0][-300:])
        elif has_car_x:
            rep.diff("catalog", "Assets.car presence", "absent (empty catalog)", "present")
        else:
            compare_loose_files(rep, tool, out_a, out_x, work)
        return rep.finish()

    compiled = xcassets
    if not (ok_x and has_car_x):
        detail = ("failed: " + msg_x[0][-300:]) if not ok_x else "exited 0 without writing Assets.car"
        rep.diff("catalog", "compile", "ok", detail)
        # Localise: compile each top-level asset alone.
        bad = []
        assets = top_level_assets(xcassets)
        for e in assets:
            single = os.path.join(work, "bisect", e, "Single.xcassets")
            make_catalog(xcassets, single, [e])
            okx, hasx, mx = xcloom_compile(rep, xc, single, os.path.join(work, "bisect", e, "out"),
                                           args.platform, args.min,
                                           app_icon if e == "%s.appiconset" % app_icon else None)
            if not okx:
                bad.append(e)
                rep.diff("asset " + e, "compile (alone)", "ok", "failed: " + mx[0][-300:])
            elif not hasx:
                # Check whether actool also skips this asset (e.g. platform-filtered idiom).
                oka_e, hasa_e, _ = actool(rep, single, os.path.join(work, "bisect", e, "apple"),
                                          args.platform, args.min,
                                          app_icon if e == "%s.appiconset" % app_icon else None)
                if oka_e and hasa_e:
                    bad.append(e)
                    rep.diff("asset " + e, "compile (alone)", "Assets.car present", "absent")
        keep = [e for e in assets if e not in bad]
        if not keep:
            return rep.finish()
        compiled = os.path.join(work, "reduced", "Reduced.xcassets")
        make_catalog(xcassets, compiled, keep)
        rep.note("continuing on a reduced catalog without: %s" % ", ".join(bad))
        shutil.rmtree(out_a)
        shutil.rmtree(out_x)
        icon = app_icon if app_icon and ("%s.appiconset" % app_icon) in keep else None
        ok_a, has_car_a, msg_a = actool(rep, compiled, out_a, args.platform, args.min, icon)
        ok_x, has_car_x, msg_x = xcloom_compile(rep, xc, compiled, out_x, args.platform, args.min, icon)
        if not ok_a:
            if is_actool_env_error(msg_a):
                rep.error("actool unavailable on reduced catalog: %s" % msg_a[-300:])
            else:
                handle_actool_rejection(rep, "reduced catalog", msg_a, ok_x, has_car_x, msg_x)
            return rep.finish()
        if not has_car_a:
            if not ok_x:
                rep.diff("reduced catalog", "compile", "ok (empty; no Assets.car)", "failed: " + msg_x[0][-300:])
            elif has_car_x:
                rep.diff("reduced catalog", "Assets.car presence", "absent (empty catalog)", "present")
            else:
                compare_loose_files(rep, tool, out_a, out_x, work)
            return rep.finish()
        if not (ok_x and has_car_x):
            detail = ("failed: " + msg_x[0][-300:]) if not ok_x else "exited 0 without writing Assets.car"
            rep.diff("reduced catalog", "compile", "ok", detail)
            return rep.finish()

    car_a, car_x = os.path.join(out_a, "Assets.car"), os.path.join(out_x, "Assets.car")
    ia, ea = assetutil(rep, car_a)
    ix, ex = assetutil(rep, car_x)
    if ia is None:
        rep.error("assetutil cannot read actool's Assets.car: %s" % ea)
    elif ix is None:
        rep.diff("catalog", "assetutil --info", "readable", ex)
    else:
        compare_assetutil(rep, ia, ix)

    names = sorted({r.get("Name") for r in (ia or [])[1:] + (ix or [])[1:]
                    if r.get("Name") and not str(r.get("Name")).startswith("ZZZZPackedAsset")})
    dump_a, dump_x = os.path.join(work, "coreui-apple"), os.path.join(work, "coreui-xcloom")
    pa = dtk.run([tool, car_a, dump_a] + names, rep)
    px = dtk.run([tool, car_x, dump_x] + names, rep)
    if pa.returncode != 0:
        rep.error("coreui_dump failed on actool's catalog: %s" % pa.err[-300:])
    elif px.returncode != 0:
        rep.diff("catalog", "CoreUI load", "ok", "coreui_dump crashed: %s" % px.err.strip()[-300:])
    else:
        with open(os.path.join(dump_a, "coreui.json")) as fh:
            da = json.load(fh)
        with open(os.path.join(dump_x, "coreui.json")) as fh:
            dx = json.load(fh)
        compare_coreui(rep, da, dx, dump_a, dump_x)
    compare_loose_files(rep, tool, out_a, out_x, work)
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
