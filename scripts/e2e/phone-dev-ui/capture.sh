#!/usr/bin/env bash
# Builds the PhoneDevUIHost fixture with the real in-app hot agent, installs it on a dedicated
# iPhone 18 Pro simulator, drives each `.dev` overlay state, and captures screenshots with this
# repository's own `xcloom sim screenshot` / `sim rotate` / `sim drag`.
#
# Usage: scripts/e2e/phone-dev-ui/capture.sh [--out DIR] [--keep-booted] [--only compare|pins]
#
# Needs Xcode, xcodegen and cargo. Uses $CARGO_TARGET_DIR when set. The simulator is named
# "xcloom-pp-ui 18 Pro" (override with XCLOOM_PHONE_UI_SIM_NAME); it is created on the newest iOS
# runtime that supports the iPhone 18 Pro, booted through `sim-boot` when that is on PATH, and shut
# down at the end unless --keep-booted is given or it was already running.
#
# Microphone access is revoked inside the simulator (`simctl privacy revoke`) before the pin
# captures, so the composer shows the permission-denied explanation and no host prompt appears.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
OUT="$REPO/target/phone-ui-shots"
KEEP_BOOTED=0
ONLY=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --keep-booted) KEEP_BOOTED=1; shift ;;
        --only) ONLY="$2"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
mkdir -p "$OUT"

SIM_NAME="${XCLOOM_PHONE_UI_SIM_NAME:-xcloom-pp-ui 18 Pro}"
DEVICE_TYPE="com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"
BUNDLE_ID="dev.xcloom.fixture.phoneui.dev"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
WORK="$TARGET_DIR/phone-dev-ui"
XC="$TARGET_DIR/debug/xcloom"
mkdir -p "$WORK"

log() { printf '==> %s\n' "$*" >&2; }

log "building xcloom"
(cd "$REPO" && cargo build -q -p xcloom-cli)

log "exporting the hot agent"
"$XC" device export-agent "$HERE/Generated" --format file >/dev/null

log "building the fixture branch dylib"
xcrun --sdk iphonesimulator clang -dynamiclib -target arm64-apple-ios17.0-simulator \
    -o "$HERE/Generated/FixtureBranch.bin" "$HERE/Branch/fixture_branch.c"

log "generating and building the host app"
xcodegen generate --quiet --spec "$HERE/project.yml" --project "$WORK"
xcodebuild -quiet \
    -project "$WORK/PhoneDevUIHost.xcodeproj" \
    -scheme PhoneDevUIHost \
    -configuration Debug \
    -sdk iphonesimulator \
    -destination "generic/platform=iOS Simulator" \
    -derivedDataPath "$WORK/DerivedData" \
    build
APP="$WORK/DerivedData/Build/Products/Debug-iphonesimulator/PhoneDevUIHost.app"
[ -d "$APP" ] || { echo "build produced no app at $APP" >&2; exit 1; }

read -r UDID SIM_STATE < <(xcrun simctl list devices -j | python3 -I -c '
import json, sys
name = sys.argv[1]
for runtime, devices in json.load(sys.stdin)["devices"].items():
    for d in devices:
        if d["name"] == name and d.get("isAvailable", True):
            print(d["udid"], d["state"]); sys.exit(0)
print("- -")
' "$SIM_NAME")
if [ "$UDID" = "-" ]; then
    RUNTIME="$(xcrun simctl list runtimes -j | python3 -I -c '
import json, sys
want = sys.argv[1]
best = None
for r in json.load(sys.stdin)["runtimes"]:
    if r.get("platform") != "iOS" or not r.get("isAvailable"):
        continue
    if not any(t["identifier"] == want for t in r.get("supportedDeviceTypes", [])):
        continue
    key = tuple(int(p) for p in r["version"].split("."))
    if best is None or key > best[0]:
        best = (key, r["identifier"])
if best is None:
    sys.exit("no installed iOS runtime supports " + want)
print(best[1])
' "$DEVICE_TYPE")"
    log "creating $SIM_NAME on $RUNTIME"
    UDID="$(xcrun simctl create "$SIM_NAME" "$DEVICE_TYPE" "$RUNTIME")"
    SIM_STATE="Shutdown"
fi

BOOTED_HERE=0
if [ "$SIM_STATE" != "Booted" ]; then
    log "booting $UDID"
    if command -v sim-boot >/dev/null 2>&1; then
        sim-boot "$UDID"
    else
        xcrun simctl boot "$UDID"
        xcrun simctl bootstatus "$UDID"
    fi
    BOOTED_HERE=1
fi
cleanup() {
    "$XC" sim rotate portrait --udid "$UDID" >/dev/null 2>&1 || true
    xcrun simctl status_bar "$UDID" clear >/dev/null 2>&1 || true
    xcrun simctl ui "$UDID" content_size large >/dev/null 2>&1 || true
    xcrun simctl ui "$UDID" appearance light >/dev/null 2>&1 || true
    if [ "$BOOTED_HERE" = 1 ] && [ "$KEEP_BOOTED" = 0 ]; then
        log "shutting down $UDID"
        xcrun simctl shutdown "$UDID" || true
    fi
}
trap cleanup EXIT

xcrun simctl install "$UDID" "$APP"
xcrun simctl privacy "$UDID" revoke microphone "$BUNDLE_ID" >/dev/null 2>&1 || true

# shot NAME STATE APPEARANCE [extra xcloom sim screenshot flags...]
shot() {
    local name="$1" state="$2" appearance="$3"
    shift 3
    log "capturing $name"
    "$XC" sim screenshot "$OUT/$name.png" --udid "$UDID" \
        --launch "$BUNDLE_ID" --terminate-first \
        --launch-arg=-XCLoomPhoneUIState --launch-arg="$state" \
        --appearance "$appearance" --status-bar "$@" >/dev/null
}

# still NAME: capture the current screen without relaunching.
still() {
    log "capturing $1"
    "$XC" sim screenshot "$OUT/$1.png" --udid "$UDID" --status-bar >/dev/null
}

# hold_handle: touch and hold the docked edge handle for 0.8 s with a real touch.
hold_handle() {
    local pt
    pt="$("$XC" sim tree --udid "$UDID" --json | python3 -I -c '
import json, sys
hit = next((e for e in json.load(sys.stdin).get("elements", []) if e.get("label") == "XCLoom Dev Tools"), None)
if hit is None:
    sys.exit("edge handle not found")
x, y, w, h = (float(hit[k]) for k in ("x", "y", "width", "height"))
print("%.0f,%.0f %.0f,%.0f" % (x + w / 2, y + h / 2, x + w / 2, y + h / 2 + 1))
')"
    # shellcheck disable=SC2086
    set -- $pt
    "$XC" sim drag --udid "$UDID" --from "$1" --to "$2" --duration 0.8 --steps 8 >/dev/null
}

# Prints `sim drag` arguments for a closed loop around the element labelled $1 on the current
# screen (read from the accessibility tree before the pin overlay hides the app from it).
loop_around() {
    "$XC" sim tree --udid "$UDID" --json | python3 -I -c '
import json, math, sys
label = sys.argv[1]
hit = next((e for e in json.load(sys.stdin).get("elements", []) if e.get("label") == label), None)
if hit is None:
    sys.exit("element not found: " + label)
x, y, w, h = (float(hit[k]) for k in ("x", "y", "width", "height"))
cx, cy = x + w / 2, y + h / 2
rx, ry = min(w / 2 + 14, cx - 8), h / 2 + 20
pts = [(cx + rx * math.cos(2 * math.pi * k / 24 - math.pi / 2),
        cy + ry * math.sin(2 * math.pi * k / 24 - math.pi / 2)) for k in range(25)]
out = ["--from", "%.0f,%.0f" % pts[0]]
for p in pts[1:-1]:
    out += ["--via", "%.0f,%.0f" % p]
out += ["--to", "%.0f,%.0f" % pts[-1]]
print(" ".join(out))
' "$1"
}

# divider_value: the compare divider's spoken value ("50 percent before", "Before only", ...).
divider_value() {
    "$XC" sim tree --udid "$UDID" --json | python3 -I -c '
import json, sys
els = json.load(sys.stdin).get("elements", [])
hit = next((e for e in els if e.get("identifier") == "xcloom.dev.compare.divider"
            or e.get("label") == "Compare divider"), None)
if hit is None:
    sys.exit("compare divider not found")
print(hit.get("value") or "")
'
}

# expect_divider WANT: fail unless the divider reads WANT.
expect_divider() {
    local got
    got="$(divider_value)"
    [ "$got" = "$1" ] || { echo "compare divider reads '$got', expected '$1'" >&2; exit 1; }
    log "divider: $got"
}

# expect_badge exact|other|same: exact and other: the two sides show different branches, the
# chips name them, and the Before chip says OTHER SCREEN only for other. same: one branch on both
# sides (a hot reload), so the chips read BEFORE and AFTER with no name.
expect_badge() {
    local got after
    got="$(element_field xcloom.dev.compare.badge label)" || got=""
    after="$(element_field xcloom.dev.compare.after_badge label)" || after=""
    case "$1:$got:$after" in
        "exact:BEFORE · "*"OTHER SCREEN:"* | "other::"* | "exact::"*) ;;
        "exact:BEFORE · "*":AFTER · "* | "other:BEFORE · "*"OTHER SCREEN:AFTER · "* | "same:BEFORE:AFTER")
            log "compare chips: $(printf '%s' "$got" | tr '\n' '/') | $after"
            return 0
            ;;
    esac
    "$XC" sim screenshot "$OUT/failed-compare-badge.png" --udid "$UDID" >/dev/null 2>&1 || true
    echo "compare chips read '${got:-<missing>}' and '${after:-<missing>}', expected the $1 case" >&2
    exit 1
}

# Before/after compare, opened from the hub with real taps: half and half, the three jumps, a
# drag of the divider, then Done back to the edge handle.
compare_flow() {
    "$XC" sim rotate portrait --udid "$UDID" >/dev/null
    shot 25a-light-portrait-compare-hub compare-hub light --min-wait-ms 3500
    "$XC" sim tap "id:xcloom.dev.sheet.compare" --udid "$UDID" >/dev/null
    sleep 1.0
    still 25b-light-portrait-compare-split
    expect_divider "50 percent before"
    expect_badge exact
    "$XC" sim tap "id:xcloom.dev.compare.mode.before" --udid "$UDID" >/dev/null
    sleep 0.8
    still 25c-light-portrait-compare-before
    expect_divider "Before only"
    "$XC" sim tap "id:xcloom.dev.compare.mode.after" --udid "$UDID" >/dev/null
    sleep 0.8
    still 25d-light-portrait-compare-after
    expect_divider "After only"
    "$XC" sim tap "id:xcloom.dev.compare.mode.split" --udid "$UDID" >/dev/null
    sleep 0.8
    expect_divider "50 percent before"
    # Drag from the middle of the screen, away from the divider, 100 pt to the left.
    "$XC" sim drag --udid "$UDID" --from 260,420 --to 160,420 --duration 0.6 --steps 30 >/dev/null
    sleep 0.5
    still 25e-light-portrait-compare-dragged
    local dragged
    dragged="$(divider_value)"
    log "divider after a 100 pt drag to the left: $dragged"
    case "$dragged" in
        "2"[0-9]" percent before"|"3"[0-9]" percent before") ;;
        *) echo "a 100 pt drag left should leave 20-39 percent before, got '$dragged'" >&2; exit 1 ;;
    esac
    "$XC" sim tap "id:xcloom.dev.compare.done" --udid "$UDID" >/dev/null
    sleep 0.8
    still 25f-light-portrait-compare-done
    "$XC" sim wait-for "label:XCLoom Dev Tools" --udid "$UDID" --timeout-ms 5000 >/dev/null
    # Captured first: under pipefail, `tree | grep -q` can end with SIGPIPE and pass wrongly.
    tree_json="$("$XC" sim tree --udid "$UDID" --json)"
    case "$tree_json" in
        *'"xcloom.dev.compare.done"'*)
            echo "compare controls still on screen after Done" >&2
            exit 1
            ;;
    esac
    log "compare closed; edge handle back"
    # Landscape keeps the divider share and the bar inside the safe area.
    "$XC" sim rotate landscape-left --udid "$UDID" >/dev/null
    shot 25g-light-landscape-compare-hub compare-hub light --min-wait-ms 3500
    # The hub's debug tiles are below the fold in landscape.
    "$XC" sim swipe up --udid "$UDID" >/dev/null
    sleep 0.6
    "$XC" sim tap "id:xcloom.dev.sheet.compare" --udid "$UDID" >/dev/null
    sleep 1.0
    still 25h-light-landscape-compare-split
    expect_divider "50 percent before"
    "$XC" sim tap "id:xcloom.dev.compare.done" --udid "$UDID" >/dev/null
    "$XC" sim rotate portrait --udid "$UDID" >/dev/null
    # On a page without its own Before, Compare shows the newest one and says it is from
    # another screen.
    shot 25i-light-portrait-compare-other-screen-hub compare-other-screen light --min-wait-ms 3500
    "$XC" sim tap "id:xcloom.dev.sheet.compare" --udid "$UDID" >/dev/null
    sleep 1.0
    still 25j-light-portrait-compare-other-screen
    expect_badge other
    "$XC" sim tap "id:xcloom.dev.compare.done" --udid "$UDID" >/dev/null
    sleep 0.8
}

# element_field ID FIELD: a field ("label", "value") of the element whose identifier is ID.
element_field() {
    "$XC" sim tree --udid "$UDID" --json | python3 -I -c '
import json, sys
want, field = sys.argv[1], sys.argv[2]
els = json.load(sys.stdin).get("elements", [])
hit = next((e for e in els if e.get("identifier") == want), None)
if hit is None:
    sys.exit("element not found: " + want)
print(hit.get(field) or "")
' "$1" "$2"
}

# expect_label ID WANT: fail unless the element ID is on screen with label WANT. On failure the
# screen and its element list are saved next to the screenshots.
expect_label() {
    local got
    if ! got="$(element_field "$1" label)" || [ "$got" != "$2" ]; then
        "$XC" sim screenshot "$OUT/failed-$1.png" --udid "$UDID" >/dev/null 2>&1 || true
        "$XC" sim tree --udid "$UDID" --json > "$OUT/failed-$1.json" 2>/dev/null || true
        echo "$1 reads '${got:-<missing>}', expected '$2' (see $OUT/failed-$1.png)" >&2
        exit 1
    fi
    log "$1: $got"
}

# expect_send_row same|below: Send sits in the tool row, or on its own row below it.
expect_send_row() {
    local got
    got="$("$XC" sim tree --udid "$UDID" --json | python3 -I -c '
import json, sys
els = {e.get("identifier"): e for e in json.load(sys.stdin).get("elements", [])}
# The left control of the row: the queue button, or Stop while recording.
add = els.get("xcloom.dev.pin.voice_stop") or els.get("xcloom.dev.pin.add_another")
send = els.get("xcloom.dev.pin.send")
if add is None or send is None:
    sys.exit("row controls not found")
mid = lambda e: float(e["y"]) + float(e["height"]) / 2
print("same" if abs(mid(add) - mid(send)) < 2 else "below" if mid(send) > mid(add) else "above")
')"
    [ "$got" = "$1" ] || { echo "Send is in the '$got' row, expected '$1'" >&2; exit 1; }
    log "send row: $got"
}

# outbox_json: every payload the app queued offline (it is not paired with a Mac here), as one
# JSON array, oldest first.
outbox_json() {
    local data
    data="$(xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" data)"
    python3 -I -c '
import json, os, sys
d = sys.argv[1]
names = sorted(os.listdir(d)) if os.path.isdir(d) else []
print(json.dumps([dict(json.load(open(os.path.join(d, n))), _file=n) for n in names]))
' "$data/Library/XCLoomBranches/outbox"
}

# circle_and_note LOOP NOTE: draw around a target and type a note (the keyboard stays up).
circle_and_note() {
    # shellcheck disable=SC2086
    "$XC" sim drag --udid "$UDID" $1 --duration 1.2 --steps 96 >/dev/null
    "$XC" sim tap "id:xcloom.dev.pin.note" --udid "$UDID" >/dev/null
    "$XC" sim type "$2" --udid "$UDID" >/dev/null
    sleep 0.6
}

# close_keyboard: a tap on the canvas beside the composer card (landscape), else just above it, or
# below it when the card sits at the top, ends editing. A hardware Return from `sim key` does not
# reach the note.
close_keyboard() {
    local pt
    pt="$("$XC" sim tree --udid "$UDID" --json | python3 -I -c '
import json, sys
els = {e.get("identifier"): e for e in json.load(sys.stdin).get("elements", [])}
note, bottom = els.get("xcloom.dev.pin.note"), els.get("xcloom.dev.pin.send")
if note is None or bottom is None:
    sys.exit("composer controls not found")
# The card is 10 pt above and 14 pt left of the note, 10 pt below Send; tap clear of it.
x0 = float(note["x"]) - 14
y0 = float(note["y"]) - 10
y1 = float(bottom["y"]) + float(bottom["height"]) + 10
if x0 > 60:
    print("%.0f,%.0f" % (x0 / 2, (y0 + y1) / 2))
else:
    print("%.0f,%.0f" % (float(note["x"]) + float(note["width"]) / 2, y0 - 30 if y0 > 150 else y1 + 30))
')"
    "$XC" sim tap "$pt" --udid "$UDID" >/dev/null
    sleep 0.8
}

# composer_shots PREFIX APPEARANCE LOOP [shot flags...]: Circle & Pin in a fresh launch, a real
# circle and note, the composer with the keyboard up and down.
composer_shots() {
    local prefix="$1" appearance="$2" loop="$3"
    shift 3
    shot "$prefix-circle-pin-instruction" pin "$appearance" --min-wait-ms 2000 "$@"
    circle_and_note "$loop" "Make this button pill-shaped"
    still "$prefix-circle-pin-composer-keyboard"
    close_keyboard
    still "$prefix-circle-pin-composer"
}

# voice_shot NAME STATE LOOP [APPEARANCE]: the composer with a staged voice state (see
# PhoneUIStateDriver's stagedVoiceState: display only, no microphone).
voice_shot() {
    shot "$1-instruction" pin "${4:-light}" --min-wait-ms 2000 --persist-ui \
        --launch-arg=-XCLoomPhoneUIVoiceState --launch-arg="$2"
    circle_and_note "$3" "Make this button pill-shaped"
    close_keyboard
    sleep 0.6
    still "$1"
}

# Circle & Pin with a queue, with real touches: two comments then Send all (2), and a comment
# kept while browsing the app, brought back from the pill by the handle and sent.
pins_flow() {
    "$XC" sim rotate portrait --udid "$UDID" >/dev/null
    shot 26a-light-portrait-pins-idle idle light --min-wait-ms 4500
    local loop1 loop2
    loop1="$(loop_around "Place Order")"
    loop2="$(loop_around "Oat Flat White")"

    shot 26b-light-portrait-pins-hub sheet light --min-wait-ms 2500
    "$XC" sim wait-for "id:xcloom.dev.sheet.circle" --udid "$UDID" --timeout-ms 5000 >/dev/null
    "$XC" sim tap "id:xcloom.dev.sheet.circle" --udid "$UDID" >/dev/null
    sleep 1.0
    expect_label xcloom.dev.pin.instruction "Circle an element"
    circle_and_note "$loop1" "Button sits too low"
    expect_label xcloom.dev.pin.add_another "Add to Queue and Circle Another"
    close_keyboard
    expect_label xcloom.dev.pin.send "Send"
    still 26b2-light-portrait-pins-first-composer
    "$XC" sim tap "id:xcloom.dev.pin.add_another" --udid "$UDID" >/dev/null
    sleep 1.0
    expect_label xcloom.dev.pin.instruction "1 comment queued · Circle next or tap Send all"
    expect_label xcloom.dev.pin.marker.1 "Comment 1: Button sits too low"
    expect_label xcloom.dev.pin.send_all "Send all (1)"
    still 26c-light-portrait-pins-one-queued

    circle_and_note "$loop2" "Price should be bold"
    # With one queued, the box being written on carries number 2, as it will in the batch shot.
    expect_label xcloom.dev.pin.marker.current "Comment 2, being written"
    close_keyboard
    expect_label xcloom.dev.pin.send "Send all (2)"
    expect_send_row same
    still 26d-light-portrait-pins-send-all-2
    "$XC" sim tap "id:xcloom.dev.pin.send" --udid "$UDID" >/dev/null
    sleep 1.2
    still 26e-light-portrait-pins-sent
    tree_json="$("$XC" sim tree --udid "$UDID" --json)"
    case "$tree_json" in
        *'"xcloom.dev.pin.composer"'*)
            echo "the pin canvas is still open after Send all" >&2
            exit 1
            ;;
    esac
    outbox_json | python3 -I -c '
import json, sys
sent = json.load(sys.stdin)
assert len(sent) == 1, sent
b = sent[0]
assert b["kind"] == "voice_pin_batch" and b["count"] == 2, b
assert b["_file"].startswith("voice_pin_batch_pin-batch-"), b["_file"]
items = b["items"]
assert [i["index"] for i in items] == [1, 2], items
assert [i["transcript"] for i in items] == ["Button sits too low", "Price should be bold"], items
assert all(i["route"] == items[0]["route"] and i["circle_norm_rect"]["width"] > 0 for i in items), items
print("==> outbox: voice_pin_batch %s, %d comments, route %s" % (b["batch_id"], b["count"], items[0]["route"]), file=sys.stderr)
'
    # Each comment names the UIKit element it circles; both share one marked capture.
    outbox_json | python3 -I "$HERE/pin_context_check.py" "$OUT" 26e-batch-shot "Place Order" "Oat Flat White"

    # Browse App keeps the queue; the pill by the handle brings the canvas back.
    shot 26f-light-portrait-pins-hub-again sheet light --min-wait-ms 2500
    "$XC" sim wait-for "id:xcloom.dev.sheet.circle" --udid "$UDID" --timeout-ms 5000 >/dev/null
    "$XC" sim tap "id:xcloom.dev.sheet.circle" --udid "$UDID" >/dev/null
    sleep 1.0
    circle_and_note "$loop1" "Check this on the cart"
    "$XC" sim tap "id:xcloom.dev.pin.add_another" --udid "$UDID" >/dev/null
    sleep 0.8
    "$XC" sim tap "id:xcloom.dev.pin.browse" --udid "$UDID" >/dev/null
    sleep 1.0
    expect_label xcloom.dev.pin.pending.count "1 comment"
    still 26g-light-portrait-pins-pending-pill
    "$XC" sim tap "id:xcloom.dev.pin.pending.add" --udid "$UDID" >/dev/null
    "$XC" sim wait-for "id:xcloom.dev.pin.instruction" --udid "$UDID" --timeout-ms 5000 >/dev/null
    expect_label xcloom.dev.pin.instruction "1 comment queued · Circle next or tap Send all"
    expect_label xcloom.dev.pin.marker.1 "Comment 1: Check this on the cart"
    still 26h-light-portrait-pins-back-to-canvas
    "$XC" sim tap "id:xcloom.dev.pin.send_all" --udid "$UDID" >/dev/null
    sleep 1.2
    tree_json="$("$XC" sim tree --udid "$UDID" --json)"
    case "$tree_json" in
        *'"xcloom.dev.pin.pending"'*)
            echo "the pending pill is still shown after sending" >&2
            exit 1
            ;;
    esac
    outbox_json | python3 -I -c '
import json, sys
sent = json.load(sys.stdin)
assert len(sent) == 1, sent
p = sent[0]
assert p["kind"] == "voice_pin" and p["transcript"] == "Check this on the cart", p
print("==> outbox: one queued comment went as voice_pin %s" % p["pin_id"], file=sys.stderr)
'
    outbox_json | python3 -I "$HERE/pin_context_check.py" "$OUT" 26h-single-shot "Place Order"
    # No branch switch in this launch: opening Circle & Pin took this page's Before, so the hub
    # offers Compare and it matches the page.
    "$XC" sim tap "label:XCLoom Dev Tools" --udid "$UDID" >/dev/null
    "$XC" sim wait-for "id:xcloom.dev.sheet.compare" --udid "$UDID" --timeout-ms 5000 >/dev/null
    "$XC" sim tap "id:xcloom.dev.sheet.compare" --udid "$UDID" >/dev/null
    sleep 1.0
    still 26i-light-portrait-pins-compare-own-before
    expect_badge same
    expect_divider "50 percent before"
    "$XC" sim tap "id:xcloom.dev.compare.done" --udid "$UDID" >/dev/null
    sleep 0.8

    # A SwiftUI page: its rows have labels only, no identifiers or source tags, so the pin is
    # named from the accessibility elements SwiftUI exposes.
    shot 26j-light-portrait-pins-swiftui swiftui light --min-wait-ms 3000
    local loop3 loopT target
    loop3="$(loop_around "New Orders")"
    loopT="$(loop_around "Truck")"
    "$XC" sim tap "label:XCLoom Dev Tools" --udid "$UDID" >/dev/null
    "$XC" sim wait-for "id:xcloom.dev.sheet.circle" --udid "$UDID" --timeout-ms 5000 >/dev/null
    "$XC" sim tap "id:xcloom.dev.sheet.circle" --udid "$UDID" >/dev/null
    sleep 1.0
    # A circle around another row with nothing written is replaced by the next stroke, not
    # queued: the send below must carry one comment, naming New Orders.
    # shellcheck disable=SC2086
    "$XC" sim drag --udid "$UDID" $loopT --duration 1.2 --steps 96 >/dev/null
    sleep 0.8
    circle_and_note "$loop3" "Badge is hard to read"
    close_keyboard
    # The card names nothing on screen; VoiceOver hears the circled row on the note.
    target="$(element_field xcloom.dev.pin.note label)"
    case "$target" in
        *"New Orders"*) log "note label: $target" ;;
        *) echo "the note reads '$target' to VoiceOver, expected the circled row's title" >&2; exit 1 ;;
    esac
    still 26k-light-portrait-pins-swiftui-composer
    "$XC" sim tap "id:xcloom.dev.pin.send" --udid "$UDID" >/dev/null
    sleep 1.2
    outbox_json | python3 -I "$HERE/pin_context_check.py" "$OUT" 26k-swiftui-shot "New Orders"

    # Secret fields: a SwiftUI SecureField and a one-time-code TextField holding known values.
    # Both are circled and sent; neither value may appear anywhere in what the app queued.
    shot 26l-light-portrait-pins-secrets swiftui light --min-wait-ms 3000
    local loop4 loop5
    loop4="$(loop_around "Password")"
    loop5="$(loop_around "One-time code")"
    "$XC" sim tap "label:XCLoom Dev Tools" --udid "$UDID" >/dev/null
    "$XC" sim wait-for "id:xcloom.dev.sheet.circle" --udid "$UDID" --timeout-ms 5000 >/dev/null
    "$XC" sim tap "id:xcloom.dev.sheet.circle" --udid "$UDID" >/dev/null
    sleep 1.0
    circle_and_note "$loop4" "Show a reveal button"
    close_keyboard
    # No queue button: a new stroke on the canvas queues the written comment as 1 and the new
    # circle becomes 2.
    circle_and_note "$loop5" "Autofill the code"
    close_keyboard
    expect_label xcloom.dev.pin.marker.1 "Comment 1: Show a reveal button"
    expect_label xcloom.dev.pin.marker.current "Comment 2, being written"
    still 26m-light-portrait-pins-secrets-composer
    "$XC" sim tap "id:xcloom.dev.pin.send" --udid "$UDID" >/dev/null
    sleep 1.2
    outbox_json | python3 -I "$HERE/pin_context_check.py" \
        --forbid "pw-Sentinel-7Q4p" --forbid "otp-482913-otp" \
        "$OUT" 26m-secrets-shot "Password" "One-time code"
}

if [ "$ONLY" = "compare" ]; then
    compare_flow
    log "screenshots written to $OUT"
    exit 0
fi
if [ "$ONLY" = "pins" ]; then
    pins_flow
    log "screenshots written to $OUT"
    exit 0
fi

"$XC" sim rotate portrait --udid "$UDID" >/dev/null
xcrun simctl ui "$UDID" content_size large

# 1. Light portrait.
shot 01-light-portrait-idle-handle idle light --min-wait-ms 4500
LOOP_ARGS="$(loop_around "Place Order")"
shot 02-light-portrait-branch-sheet sheet light --min-wait-ms 2500
# A real in-process switch to a stored branch, then a switch back that this build cannot do.
shot 02b-light-portrait-branch-sheet-switched sheet-switched light --min-wait-ms 3000
"$XC" sim tap "id:xcloom.dev.sheet.return_baseline" --udid "$UDID" >/dev/null
still 02c-light-portrait-branch-sheet-switch-failed
shot 04-light-portrait-blackbox-sheet blackbox light --min-wait-ms 2500
"$XC" sim tap "id:xcloom.dev.blackbox.preview_toggle" --udid "$UDID" >/dev/null
sleep 0.6
still 04b-light-portrait-blackbox-sheet-preview
# A system screenshot only shows the passive pill; the app underneath keeps its touches.
shot 13-light-portrait-screenshot-pill screenshot-pill light --min-wait-ms 2200
shot 14-light-portrait-hub-trace-ready hub-trace light --min-wait-ms 3000
"$XC" sim swipe up --udid "$UDID" >/dev/null
still 14b-light-portrait-hub-triggers
# Touch and hold the handle: freezes the trace and opens the sheet directly.
shot 15-light-portrait-before-hold traffic light --min-wait-ms 2500
hold_handle
sleep 1.2
still 15b-light-portrait-hold-blackbox-sheet
shot 05-light-portrait-before-badge before light --min-wait-ms 2500
compare_flow
"$XC" sim rotate portrait --udid "$UDID" >/dev/null
shot 06-light-portrait-pairing-sheet pairing light --min-wait-ms 2500

# Circle-pin composer: enter the mode, draw around the button (found on the idle screen) with real
# touches, type a note, then try the microphone (revoked above, so it explains why not).
shot 03a-light-portrait-circle-pin-instruction pin light --min-wait-ms 2000
# shellcheck disable=SC2086
"$XC" sim drag --udid "$UDID" $LOOP_ARGS --duration 1.2 --steps 96 >/dev/null
"$XC" sim tap "id:xcloom.dev.pin.note" --udid "$UDID" >/dev/null
"$XC" sim type "Make this button pill-shaped" --udid "$UDID" >/dev/null
still 03c-light-portrait-circle-pin-composer-keyboard
close_keyboard
still 03-light-portrait-circle-pin-composer
"$XC" sim tap "id:xcloom.dev.pin.mic" --udid "$UDID" >/dev/null
sleep 0.6
expect_label xcloom.dev.pin.mic "Microphone Unavailable"
still 03b-light-portrait-circle-pin-mic-denied
# The composer's x clears only the circle: back to drawing, the note kept for the next circle.
"$XC" sim tap "id:xcloom.dev.pin.close" --udid "$UDID" >/dev/null
sleep 0.8
expect_label xcloom.dev.pin.instruction "Circle an element"
still 03d-light-portrait-circle-pin-closed
# shellcheck disable=SC2086
"$XC" sim drag --udid "$UDID" $LOOP_ARGS --duration 1.2 --steps 96 >/dev/null
sleep 0.8
note_value="$(element_field xcloom.dev.pin.note value)"
[ "$note_value" = "Make this button pill-shaped" ] || {
    echo "the note reads '$note_value' after x and a new circle, expected it kept" >&2
    exit 1
}
log "note kept after x: $note_value"
voice_shot 03e-light-portrait-circle-pin-recording recording "$LOOP_ARGS"
expect_label xcloom.dev.pin.voice_stop "Stop Recording"
expect_label xcloom.dev.pin.voice_discard "Discard Recording"
voice_shot 03f-light-portrait-circle-pin-recorded recorded "$LOOP_ARGS"
expect_label xcloom.dev.pin.voice_remove "Delete Voice Note"

# Cold launch: the overlay is asked to attach before any scene exists and must attach by itself.
shot 12-cold-launch-attach idle light --min-wait-ms 1500 \
    --launch-arg=-XCLoomPhoneUIColdAttach --launch-arg=YES
"$XC" sim wait-for "label:XCLoom Dev Tools" --udid "$UDID" --timeout-ms 5000 >/dev/null

# 2. Dark portrait.
shot 07-dark-portrait-branch-sheet sheet dark --min-wait-ms 2500
shot 08-dark-portrait-idle-handle idle dark --min-wait-ms 4500
shot 16-dark-portrait-blackbox-sheet blackbox dark --min-wait-ms 2500
shot 17-dark-portrait-screenshot-pill screenshot-pill dark --min-wait-ms 2200
shot 18-dark-portrait-hub-trace-ready hub-trace dark --min-wait-ms 3000
# --persist-ui keeps dark mode for the stills after the launch shot.
composer_shots 03g-dark-portrait dark "$LOOP_ARGS" --persist-ui
"$XC" sim tap "id:xcloom.dev.pin.mic" --udid "$UDID" >/dev/null
sleep 0.6
still 03k-dark-portrait-circle-pin-mic-denied
voice_shot 03j-dark-portrait-circle-pin-recording recording "$LOOP_ARGS" dark
xcrun simctl ui "$UDID" appearance light

# 4. Dynamic Type AX3, then the same sheet scrolled to its debug actions.
shot 11-ax3-portrait-branch-sheet sheet light --content-size accessibility-extra-extra-large \
    --min-wait-ms 2500 --persist-ui
"$XC" sim swipe up --udid "$UDID" >/dev/null
still 11b-ax3-portrait-branch-sheet-scrolled
shot 19-ax3-portrait-blackbox-sheet blackbox light --content-size accessibility-extra-extra-large \
    --min-wait-ms 2500 --persist-ui
# Scroll the tiles from inside them; a centred swipe would start on the pinned buttons.
"$XC" sim drag --udid "$UDID" --from 200,360 --to 200,80 --duration 0.5 --steps 30 >/dev/null
sleep 0.8
still 19b-ax3-portrait-blackbox-sheet-scrolled
shot 20-ax3-portrait-screenshot-pill screenshot-pill light --content-size accessibility-extra-extra-large \
    --min-wait-ms 2200 --persist-ui
shot 21-ax3-portrait-hub-trace-ready hub-trace light --content-size accessibility-extra-extra-large \
    --min-wait-ms 3000 --persist-ui
"$XC" sim swipe up --udid "$UDID" >/dev/null
still 21b-ax3-portrait-hub-scrolled
# The button moves at AX3, so the loop is measured on an AX3 screen.
shot 03h-ax3-portrait-idle idle light --content-size accessibility-extra-extra-large \
    --min-wait-ms 3000 --persist-ui
AX3_LOOP="$(loop_around "Place Order")"
AX3_OAT_LOOP="$(loop_around "Oat Flat White")"
composer_shots 03h-ax3-portrait light "$AX3_LOOP" --content-size accessibility-extra-extra-large --persist-ui
# AX3 with a comment queued: the number on the box and Send all (2) in the tool row.
"$XC" sim tap "id:xcloom.dev.pin.add_another" --udid "$UDID" >/dev/null
sleep 1.0
circle_and_note "$AX3_LOOP" "Second comment"
close_keyboard
# Checked with the keyboard down: at AX3 the circled button sits under the keyboard.
expect_label xcloom.dev.pin.marker.current "Comment 2, being written"
expect_label xcloom.dev.pin.send "Send all (2)"
# With the 34 pt icons the row still fits Send all (2) at AX3 on this 402 pt phone; Send wraps
# only when the measured row is wider than the card (narrower panes, longer counts).
expect_send_row same
still 03l-ax3-portrait-circle-pin-queued
# AX3, recording (staged), one comment queued by drawing the next circle: the voice bar and
# Send all (2) do not fit one row, so Send takes its own row below.
shot 03m-ax3-portrait-circle-pin-queued-recording-instruction pin light \
    --content-size accessibility-extra-extra-large --min-wait-ms 2000 --persist-ui \
    --launch-arg=-XCLoomPhoneUIVoiceState --launch-arg=recording
circle_and_note "$AX3_LOOP" "First comment"
close_keyboard
circle_and_note "$AX3_OAT_LOOP" "Second comment"
close_keyboard
sleep 0.6
expect_label xcloom.dev.pin.send "Send all (2)"
expect_label xcloom.dev.pin.marker.1 "Comment 1: First comment"
expect_send_row below
still 03m-ax3-portrait-circle-pin-queued-recording
xcrun simctl ui "$UDID" content_size large

# 3. Landscape.
"$XC" sim rotate landscape-left --udid "$UDID" >/dev/null
shot 09-light-landscape-idle-handle idle light --min-wait-ms 4500
# Right after the rotation and the text-size reset the launch can land on the home screen; check
# that Checkout is up and relaunch once (logged) before measuring the loop.
if ! "$XC" sim wait-for "label:Place Order" --udid "$UDID" --timeout-ms 8000 >/dev/null; then
    log "Checkout is not on screen after rotating; relaunching once"
    shot 09-light-landscape-idle-handle idle light --min-wait-ms 4500
fi
LANDSCAPE_LOOP="$(loop_around "Place Order")"
shot 10-light-landscape-before-badge before light --min-wait-ms 2500
shot 22-light-landscape-blackbox-sheet blackbox light --min-wait-ms 2500
shot 23-light-landscape-screenshot-pill screenshot-pill light --min-wait-ms 2200
shot 24-dark-landscape-blackbox-sheet blackbox dark --min-wait-ms 2500
composer_shots 03i-light-landscape light "$LANDSCAPE_LOOP"

log "screenshots written to $OUT"
