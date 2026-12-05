#!/usr/bin/env bash
# README claims:
#   - ARM64 reachability & Assets.car audit (`149 MB` app): `xcloom xray` `0.38s` local.
#   - `< 200ms` offline App Store `ITMS-*` and Guideline 2.5.2 preflight.
#
# Fixture: fixtures.py archive scaled to ~149 MB app (main Mach-O blob 60 MB,
# resources 63 MB, 26 nested bundles), packed once with `xcloom pack-ipa` (ad-hoc).
# Measured: `xcloom xray OUT.ipa --json` and `xcloom preflight OUT.ipa --method
# {development,app-store} --json` on the same .ipa. No Apple baseline exists for
# either command. Caveat: the fixture Mach-Os are tiny C programs, so the ARM64
# call-graph part of xray has little code to walk; real apps with 100+ MB of
# __TEXT will take longer. No Assets.car is present in the fixture.
source "$(dirname "$0")/common.sh"
bench_header "xray + preflight (.ipa)"
ensure_xcloom
make_xc_wrapper

FX="$BENCH_TMP/fixture.xcarchive"
python3 -I "$BENCH_DIR/fixtures.py" archive --out "$FX" --main-blob-mb 60 --resources-mb 63 | tee -a "$BENCH_LOG"
IPA="$BENCH_TMP/fixture.ipa"
"$XC" pack-ipa "$FX" "$IPA" --signing-identity - --rust-sign --no-fallback --method development >>"$BENCH_LOG" 2>&1 \
  || die "pack-ipa failed while preparing the xray fixture"
say "ipa: $(wc -c <"$IPA" | tr -d ' ') bytes"

timeit xray.ipa_149mb -- "$XC" xray "$IPA" --json
timeit preflight.development -- "$XC" preflight "$IPA" --method development --json
timeit preflight.app_store --allow-fail -- "$XC" preflight "$IPA" --method app-store --json
pf="$("$XC" preflight "$IPA" --method app-store --json 2>/dev/null | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print("ok=%s checks_passed=%s issues=%d" % (d.get("ok"), d.get("checks_passed"), len(d.get("issues",[]))))' 2>/dev/null || echo unparsable)"
say "preflight app-store verdict on ad-hoc fixture: $pf"
