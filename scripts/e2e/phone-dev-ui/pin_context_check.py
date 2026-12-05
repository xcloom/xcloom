"""Check the element context and marked screenshots of the last pin the fixture app queued.

Usage: outbox_json | python3 -I pin_context_check.py [--forbid TEXT ...] OUT_DIR NAME LABEL [LABEL ...]

Reads the outbox payloads (a JSON array) on stdin and checks the newest `voice_pin` or
`voice_pin_batch`:
- comment N has `hit_elements` whose labels include LABEL N, and a `hit_element_id` that names
  an element (not `route:...`);
- every comment is on a screenshot, each one starts with FF D8 FF, is at most 512 KiB, and
  `sips` decodes it to an image at most 750 px wide.
- no --forbid TEXT (a secret the circled fields hold) appears anywhere in the outbox.
The screenshots are written to OUT_DIR/NAME-<n>.jpg. Exits non-zero on any failure.
"""

import base64
import json
import os
import subprocess
import sys

MAX_SHOT_BYTES = 512 * 1024
MAX_WIDTH = 750


def fail(msg):
    print("pin context check failed: " + msg, file=sys.stderr)
    sys.exit(1)


def decode_size(path):
    out = subprocess.run(
        ["/usr/bin/sips", "-g", "pixelWidth", "-g", "pixelHeight", path],
        capture_output=True, text=True, check=False,
    )
    dims = {}
    for line in out.stdout.splitlines():
        key, _, val = line.strip().partition(": ")
        if key in ("pixelWidth", "pixelHeight") and val.isdigit():
            dims[key] = int(val)
    if out.returncode != 0 or len(dims) != 2:
        fail("sips cannot read %s: %s" % (path, out.stderr.strip() or out.stdout.strip()))
    return dims["pixelWidth"], dims["pixelHeight"]


def main():
    args, forbidden = sys.argv[1:], []
    while args and args[0] == "--forbid":
        forbidden.append(args[1])
        args = args[2:]
    out_dir, name, labels = args[0], args[1], args[2:]
    raw = sys.stdin.read()
    for secret in forbidden:
        hits = raw.count(secret)
        if hits:
            fail("a forbidden secret appears %d times in the outbox" % hits)
    sent = [p for p in json.loads(raw) if p.get("kind") in ("voice_pin", "voice_pin_batch")]
    if not sent:
        fail("no pin in the outbox")
    pin = sent[-1]
    if pin["kind"] == "voice_pin":
        items = [pin]
        shots = [{"indices": [1], "jpeg_b64": pin.get("screenshot_jpeg_b64")}]
    else:
        items = pin["items"]
        shots = pin.get("screenshots") or []
    if len(items) != len(labels):
        fail("%d comments, expected %d" % (len(items), len(labels)))

    summary = []
    for n, (item, want) in enumerate(zip(items, labels), start=1):
        elems = item.get("hit_elements") or []
        got = [e.get("label", "") for e in elems]
        if not any(want in g for g in got):
            fail("comment %d: no element labelled %r in %r" % (n, want, got))
        hit_id = item.get("hit_element_id", "")
        if hit_id.startswith("route:") or not hit_id:
            fail("comment %d: hit_element_id %r names no element" % (n, hit_id))
        summary.append("%d: %s (%d elements, id %s)" % (n, got[0] if got else "-", len(elems), hit_id))

    covered = sorted(i for s in shots for i in s.get("indices", []))
    if covered != list(range(1, len(items) + 1)):
        fail("screenshots cover comments %r of %d" % (covered, len(items)))
    total = 0
    for k, shot in enumerate(shots, start=1):
        if not shot.get("jpeg_b64"):
            fail("screenshot %d is missing" % k)
        jpeg = base64.b64decode(shot["jpeg_b64"], validate=True)
        if not jpeg.startswith(b"\xff\xd8\xff"):
            fail("screenshot %d does not start with FF D8 FF" % k)
        if len(jpeg) > MAX_SHOT_BYTES:
            fail("screenshot %d is %d bytes" % (k, len(jpeg)))
        total += len(jpeg)
        path = os.path.join(out_dir, "%s-%d.jpg" % (name, k))
        with open(path, "wb") as f:
            f.write(jpeg)
        width, height = decode_size(path)
        if not 0 < width <= MAX_WIDTH:
            fail("screenshot %d is %d px wide" % (k, width))
        summary.append("shot %d: comments %s, %dx%d px, %d bytes" % (k, shot["indices"], width, height, len(jpeg)))
    if forbidden:
        summary.append("%d secrets absent from %d bytes of outbox" % (len(forbidden), len(raw)))
    print("==> %s %s: %s" % (pin["kind"], name, "; ".join(summary)), file=sys.stderr)


main()
