#!/usr/bin/env python3
"""Generate a feature-matrix .xcassets catalog for the Assets.car differential check.

Every asset is synthesised from code (no binary files in git):
  - Photo            PNG @1x/@2x/@3x, each scale a different pattern (wrong-scale picks are visible)
  - JpegPhoto        JPEG @2x (converted with `sips`)
  - Brand            named color, sRGB, with a dark-appearance variant
  - WideP3           named color in display-p3
  - VectorPDF        single-scale PDF with preserves-vector-representation
  - VectorSVG        single-scale SVG
  - Localized        localizable image (en + zh-Hans + base)
  - Stretch          9-part slicing (cap insets)
  - AppIcon          iOS single-size 1024 icon with dark + tinted appearances
  - Blob             data set
  - star.circle.diff custom symbol set (SF Symbols template SVG)

Usage: gen_xcassets.py <out-dir>   (creates <out-dir>/Assets.xcassets)
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import zlib


def png_bytes(w, h, pixel_fn, alpha=True):
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            r, g, b, a = pixel_fn(x, y)
            row += bytes((r, g, b, a)) if alpha else bytes((r, g, b))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    color_type = 6 if alpha else 2
    ihdr = struct.pack(">IIBBBBB", w, h, 8, color_type, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def checker(c1, c2, cell, alpha_edge=False):
    def f(x, y):
        c = c1 if ((x // cell) + (y // cell)) % 2 == 0 else c2
        a = 255
        if alpha_edge and (x < 2 or y < 2):
            a = 96
        return (c[0], c[1], c[2], a)
    return f


def write(path, data, mode="wb"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as fh:
        fh.write(data)


def contents(path, obj):
    write(os.path.join(path, "Contents.json"),
          json.dumps(obj, indent=2, sort_keys=True) + "\n", mode="w")


INFO = {"author": "xcode", "version": 1}

def pdf_bytes():
    """A 40x30 pt single-page vector PDF with a valid xref table."""
    stream = (b"1 0 0 rg 0 0 20 30 re f\n"
              b"0 0 1 rg 20 0 20 15 re f\n"
              b"0 0.6 0 rg 20 15 20 15 re f")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 40 30] /Contents 4 0 R /Resources << >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += str(i).encode() + b" 0 obj\n" + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 " + str(len(objs) + 1).encode() + b"\n0000000000 65535 f \n"
    for off in offsets:
        out += ("%010d 00000 n \n" % off).encode()
    out += (b"trailer\n<< /Size " + str(len(objs) + 1).encode() + b" /Root 1 0 R >>\nstartxref\n"
            + str(xref).encode() + b"\n%%EOF\n")
    return bytes(out)


SVG = """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="48" height="32" viewBox="0 0 48 32">
  <rect x="0" y="0" width="24" height="32" fill="#ff8000"/>
  <rect x="24" y="0" width="24" height="16" fill="#0080ff"/>
  <circle cx="36" cy="24" r="8" fill="#20c040"/>
</svg>
"""

# Minimal SF Symbols 3 static template: one Regular-M glyph plus the required guides.
SYMBOL_SVG = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="3300" height="2200">
 <!--glyph: "", point size: 100.0, font version: "Version 17.0d0e1", template writer version: "18"-->
 <g id="Notes">
  <rect height="2200" id="artboard" style="fill:white;opacity:1" width="3300" x="0" y="0"/>
  <line style="fill:none;stroke:black;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="292" y2="292"/>
  <text style="stroke:none;fill:black;font-family:sans-serif;font-size:13;font-weight:bold;" transform="matrix(1 0 0 1 263 322)">Weight/Scale Variations</text>
 </g>
 <g id="Guides">
  <g id="H-reference" style="fill:#27AAE1;stroke:none;" transform="matrix(1 0 0 1 339 696)">
   <path d="M0.993654 0L3.63775 0L29.1888-70.9312L30.0376-70.9312L30.0376-73.6714L28.3299-73.6714ZM10.0376-26.2104L47.6876-26.2104L46.9135-28.5615L10.8117-28.5615ZM55.1367 0L57.7807 0L30.0376-73.6714L29.1888-73.6714L29.1888-70.9312Z"/>
  </g>
  <line id="Baseline-S" style="fill:none;stroke:#27AAE1;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="696" y2="696"/>
  <line id="Capline-S" style="fill:none;stroke:#27AAE1;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="625.541" y2="625.541"/>
  <line id="Baseline-M" style="fill:none;stroke:#27AAE1;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="1126" y2="1126"/>
  <line id="Capline-M" style="fill:none;stroke:#27AAE1;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="1055.54" y2="1055.54"/>
  <line id="Baseline-L" style="fill:none;stroke:#27AAE1;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="1556" y2="1556"/>
  <line id="Capline-L" style="fill:none;stroke:#27AAE1;opacity:1;stroke-width:0.5;" x1="263" x2="3036" y1="1485.54" y2="1485.54"/>
  <line id="right-margin-Regular-M" style="fill:none;stroke:#00AEEF;stroke-width:0.5;opacity:1.0;" x1="1471.01" x2="1471.01" y1="1030.79" y2="1150.12"/>
  <line id="left-margin-Regular-M" style="fill:none;stroke:#00AEEF;stroke-width:0.5;opacity:1.0;" x1="1382.18" x2="1382.18" y1="1030.79" y2="1150.12"/>
 </g>
 <g id="Symbols">
  <g id="Regular-M" transform="matrix(1 0 0 1 1382.18 1126)">
   <path d="M44.4 9.7C69.0 9.7 88.8-10.1 88.8-34.7C88.8-59.2 69.0-79.0 44.4-79.0C19.9-79.0 0-59.2 0-34.7C0-10.1 19.9 9.7 44.4 9.7ZM44.4 1.6C24.3 1.6 8.2-14.6 8.2-34.7C8.2-54.7 24.3-70.9 44.4-70.9C64.5-70.9 80.7-54.7 80.7-34.7C80.7-14.6 64.5 1.6 44.4 1.6ZM30.2-15.4L44.4-24.0L58.6-15.4L54.8-31.6L67.4-42.4L50.9-43.8L44.4-59.2L37.9-43.8L21.4-42.4L34.0-31.6Z"/>
  </g>
 </g>
</svg>
"""


def color_components(space, r, g, b, a="1.000"):
    return {"color": {"color-space": space,
                      "components": {"red": r, "green": g, "blue": b, "alpha": a}},
            "idiom": "universal"}


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: gen_xcassets.py <out-dir> [--mac-icon]")
    root = os.path.join(sys.argv[1], "Assets.xcassets")
    if os.path.exists(root):
        shutil.rmtree(root)
    contents(root, {"info": INFO})

    # Photo: three scales, distinct colours per scale.
    d = os.path.join(root, "Photo.imageset")
    pal = {1: ((220, 30, 30), (250, 230, 40)), 2: ((30, 180, 60), (20, 40, 220)),
           3: ((140, 20, 200), (240, 140, 20))}
    imgs = []
    for s in (1, 2, 3):
        fn = "photo@%dx.png" % s if s > 1 else "photo.png"
        write(os.path.join(d, fn), png_bytes(20 * s, 12 * s, checker(pal[s][0], pal[s][1], 2 * s, True)))
        imgs.append({"filename": fn, "idiom": "universal", "scale": "%dx" % s})
    contents(d, {"images": imgs, "info": INFO})

    # JpegPhoto: JPEG @2x via sips.
    d = os.path.join(root, "JpegPhoto.imageset")
    tmp_png = os.path.join(sys.argv[1], "jpeg-src.png")
    write(tmp_png, png_bytes(64, 48, checker((200, 120, 60), (40, 90, 160), 8), alpha=False))
    os.makedirs(d, exist_ok=True)
    subprocess.run(["sips", "-s", "format", "jpeg", "-s", "formatOptions", "90", tmp_png,
                    "--out", os.path.join(d, "jpeg@2x.jpg")], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.remove(tmp_png)
    contents(d, {"images": [{"idiom": "universal", "scale": "1x"},
                            {"filename": "jpeg@2x.jpg", "idiom": "universal", "scale": "2x"},
                            {"idiom": "universal", "scale": "3x"}], "info": INFO})

    # Brand: sRGB with dark variant.
    d = os.path.join(root, "Brand.colorset")
    light = color_components("srgb", "0.900", "0.200", "0.100")
    dark = color_components("srgb", "0.100", "0.300", "0.950")
    dark["appearances"] = [{"appearance": "luminosity", "value": "dark"}]
    contents(d, {"colors": [light, dark], "info": INFO})

    # WideP3: display-p3.
    d = os.path.join(root, "WideP3.colorset")
    contents(d, {"colors": [color_components("display-p3", "1.000", "0.000", "0.200", "0.800")],
                 "info": INFO})

    # VectorPDF.
    d = os.path.join(root, "VectorPDF.imageset")
    write(os.path.join(d, "vector.pdf"), pdf_bytes())
    contents(d, {"images": [{"filename": "vector.pdf", "idiom": "universal"}], "info": INFO,
                 "properties": {"preserves-vector-representation": True}})

    # VectorSVG.
    d = os.path.join(root, "VectorSVG.imageset")
    write(os.path.join(d, "vector.svg"), SVG, mode="w")
    contents(d, {"images": [{"filename": "vector.svg", "idiom": "universal"}], "info": INFO,
                 "properties": {"preserves-vector-representation": True}})

    # Localized: base + en + zh-Hans.
    d = os.path.join(root, "Localized.imageset")
    imgs = []
    for loc, col in ((None, (128, 128, 128)), ("en", (0, 160, 255)), ("zh-Hans", (255, 60, 60))):
        fn = "loc-%s@2x.png" % (loc or "base")
        write(os.path.join(d, fn), png_bytes(16, 16, checker(col, (255, 255, 255), 4)))
        e = {"filename": fn, "idiom": "universal", "scale": "2x"}
        if loc:
            e["locale"] = loc
        imgs.append(e)
    contents(d, {"images": imgs, "info": INFO, "properties": {"localizable": True}})

    # Stretch: 9-part slicing.
    d = os.path.join(root, "Stretch.imageset")
    write(os.path.join(d, "stretch@2x.png"),
          png_bytes(30, 30, lambda x, y: (255, 0, 0, 255) if x < 8 or y < 8 or x >= 22 or y >= 22
                    else (0, 0, 255, 255)))
    contents(d, {"images": [{"filename": "stretch@2x.png", "idiom": "universal", "scale": "2x",
                             "resizing": {"mode": "9-part",
                                          "center": {"mode": "stretch", "width": 14, "height": 14},
                                          "cap-insets": {"top": 8, "bottom": 8, "left": 8,
                                                         "right": 8}}}],
                 "info": INFO})

    # AppIcon: single-size 1024 with dark + tinted appearances.
    d = os.path.join(root, "AppIcon.appiconset")
    write(os.path.join(d, "icon-1024.png"),
          png_bytes(1024, 1024, checker((10, 120, 200), (250, 250, 250), 128), alpha=False))
    write(os.path.join(d, "icon-1024-dark.png"),
          png_bytes(1024, 1024, checker((5, 5, 40), (200, 200, 40), 128)))
    write(os.path.join(d, "icon-1024-tinted.png"),
          png_bytes(1024, 1024, checker((90, 90, 90), (230, 230, 230), 128), alpha=False))
    contents(d, {"images": [
        {"filename": "icon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"},
        {"appearances": [{"appearance": "luminosity", "value": "dark"}],
         "filename": "icon-1024-dark.png", "idiom": "universal", "platform": "ios",
         "size": "1024x1024"},
        {"appearances": [{"appearance": "luminosity", "value": "tinted"}],
         "filename": "icon-1024-tinted.png", "idiom": "universal", "platform": "ios",
         "size": "1024x1024"}], "info": INFO})

    # Blob: data set.
    d = os.path.join(root, "Blob.dataset")
    write(os.path.join(d, "blob.json"), json.dumps({"diff": "data-set", "n": list(range(32))}),
          mode="w")
    contents(d, {"data": [{"filename": "blob.json", "idiom": "universal",
                           "universal-type-identifier": "public.json"}], "info": INFO})

    # Custom symbol.
    d = os.path.join(root, "star.circle.diff.symbolset")
    write(os.path.join(d, "star.circle.diff.svg"), SYMBOL_SVG, mode="w")
    contents(d, {"info": INFO, "symbols": [{"filename": "star.circle.diff.svg", "idiom": "universal"}]})

    if "--mac-icon" in sys.argv[2:]:
        # Replace the iOS icon set with a macOS one (16..512 pt at 1x/2x).
        d = os.path.join(root, "AppIcon.appiconset")
        shutil.rmtree(d)
        imgs = []
        for pt in (16, 32, 128, 256, 512):
            for sc in (1, 2):
                px = pt * sc
                fn = "mac-%d@%dx.png" % (pt, sc)
                write(os.path.join(d, fn), png_bytes(px, px, checker((10, 120, 200), (250, 250, 250),
                                                                    max(1, px // 8)), alpha=False))
                imgs.append({"filename": fn, "idiom": "mac", "scale": "%dx" % sc,
                             "size": "%dx%d" % (pt, pt)})
        contents(d, {"images": imgs, "info": INFO})

    print(root)


if __name__ == "__main__":
    main()
