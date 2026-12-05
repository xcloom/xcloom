"""Minimal stdlib-only PNG encode/decode used by the E2E ladder.

Encoding produces fixture icons/images; decoding judges simulator screenshots
("not all black"). Only 8-bit RGB/RGBA/gray, non-interlaced images are decoded,
which covers `xcrun simctl io <udid> screenshot --type=png` output.
"""

from __future__ import annotations

import struct
import zlib


def _chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def encode_rgb(width: int, height: int, pixel) -> bytes:
    """Encode an opaque RGB PNG. `pixel(x, y)` returns an (r, g, b) tuple."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)  # filter: none
        for x in range(width):
            r, g, b = pixel(x, y)
            rows += bytes((r & 255, g & 255, b & 255))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + _chunk(b"IEND", b"")
    )


def icon_png(size: int, seed: int) -> bytes:
    """A deterministic, non-uniform opaque icon (gradient + ring) of `size` px."""
    base = ((seed * 67) % 200, (seed * 131) % 200, (seed * 29) % 200)
    c = size / 2.0
    r_out, r_in = size * 0.38, size * 0.26
    # Build row templates for speed: pixel value depends on x and y.
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        dy = (y - c) * (y - c)
        for x in range(size):
            d2 = (x - c) * (x - c) + dy
            if r_in * r_in <= d2 <= r_out * r_out:
                rows += b"\xf5\xf5\xf5"
            else:
                rows += bytes(
                    (
                        (base[0] + x * 55 // size) & 255,
                        (base[1] + y * 55 // size) & 255,
                        (base[2] + (x + y) * 27 // size) & 255,
                    )
                )
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(rows), 6))
        + _chunk(b"IEND", b"")
    )


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def decode(data: bytes):
    """Return (width, height, channels, rows) where rows is a list of bytearrays."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    pos, idat = 8, bytearray()
    width = height = depth = ctype = interlace = None
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        tag = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if tag == b"IHDR":
            width, height, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
        elif tag == b"IDAT":
            idat += body
        elif tag == b"IEND":
            break
    if depth != 8 or interlace != 0 or ctype not in (0, 2, 4, 6):
        raise ValueError(f"unsupported PNG (depth={depth}, color_type={ctype}, interlace={interlace})")
    channels = {0: 1, 2: 3, 4: 2, 6: 4}[ctype]
    raw = zlib.decompress(bytes(idat))
    stride = width * channels
    rows, prev = [], bytearray(stride)
    i = 0
    for _ in range(height):
        ftype = raw[i]
        line = bytearray(raw[i + 1 : i + 1 + stride])
        i += 1 + stride
        if ftype == 1:
            for x in range(channels, stride):
                line[x] = (line[x] + line[x - channels]) & 255
        elif ftype == 2:
            for x in range(stride):
                line[x] = (line[x] + prev[x]) & 255
        elif ftype == 3:
            for x in range(stride):
                left = line[x - channels] if x >= channels else 0
                line[x] = (line[x] + ((left + prev[x]) >> 1)) & 255
        elif ftype == 4:
            for x in range(stride):
                left = line[x - channels] if x >= channels else 0
                upleft = prev[x - channels] if x >= channels else 0
                line[x] = (line[x] + _paeth(left, prev[x], upleft)) & 255
        elif ftype != 0:
            raise ValueError(f"bad PNG filter {ftype}")
        rows.append(line)
        prev = line
    return width, height, channels, rows


def screenshot_stats(path: str, step: int = 7) -> dict:
    """Sample every `step`-th pixel: fraction of non-black pixels and distinct colors."""
    with open(path, "rb") as fh:
        w, h, ch, rows = decode(fh.read())
    total = nonblack = 0
    colors = set()
    for y in range(0, h, step):
        row = rows[y]
        for x in range(0, w, step):
            px = tuple(row[x * ch : x * ch + min(ch, 3)])
            total += 1
            if max(px) > 16:
                nonblack += 1
            if len(colors) < 4096:
                colors.add(px)
    return {
        "width": w,
        "height": h,
        "sampled": total,
        "nonblack_fraction": round(nonblack / max(total, 1), 4),
        "distinct_colors": len(colors),
    }
