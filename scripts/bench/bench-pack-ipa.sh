#!/usr/bin/env bash
# README claim: `.xcarchive -> .ipa` pack & sign (`80 MB`, 26 nested bundles):
#   `xcodebuild -exportArchive` 43.0s vs `xcloom pack-ipa` 1.48s (1.40-1.56s).
#
# Fixture: fixtures.py archive (default ~85 MB app, 26 nested bundles: 13 .appex
# + 13 .framework, every bundle an arm64 Mach-O; ~30 MB of payload is embedded
# in the main Mach-O via -sectcreate so it is page-hashed; half incompressible).
#
# Same-scope comparison (both start from the same .xcarchive and end with an
# .ipa on disk, both ad-hoc signed, single machine, warm page cache):
#   xcloom side : `xcloom pack-ipa ARCHIVE OUT.ipa --signing-identity - --rust-sign
#                 --no-fallback --method development` (pure-Rust ad-hoc signing of
#                 all 27 bundles + parallel zlib-rs zip). Run with an empty HOME
#                 so no App Store Connect credentials or profiles are found.
#   Apple side  : apple_pack_adhoc.sh = `ditto` the .app into Payload/, sequential
#                 `codesign --force -s -` on each nested bundle then the app, then
#                 `ditto -c -k --keepParent Payload OUT.ipa` (single-threaded zip).
# NOT done on either side: certificate/CMS signing, provisioning-profile embedding,
# entitlements, Keychain access, symbol upload, App Store thinning/validation.
# `xcodebuild -exportArchive` itself is NOT run: it needs a real signing identity
# and profile and may contact Apple; the README's 43.0s baseline is therefore not
# reproduced by this script.
# Each output .ipa is unpacked and checked with `codesign --verify --deep --strict`;
# a timing is only meaningful if both outputs verify.
source "$(dirname "$0")/common.sh"
bench_header "pack-ipa (.xcarchive -> .ipa, ad-hoc)"
ensure_xcloom
make_xc_wrapper

FX="$BENCH_TMP/fixture.xcarchive"
python3 -I "$BENCH_DIR/fixtures.py" archive --out "$FX" ${PACK_FIXTURE_ARGS:-} | tee -a "$BENCH_LOG"
W="$BENCH_TMP/work"
mkdir -p "$W"
clone="rm -rf '$W/a.xcarchive' '$W/out.ipa' && (cp -c -R '$FX' '$W/a.xcarchive' 2>/dev/null || cp -R '$FX' '$W/a.xcarchive')"

verify_ipa() {
  local ipa="$1" name="$2" d="$W/verify-$2"
  rm -rf "$d"; mkdir -p "$d"
  (cd "$d" && unzip -q "$ipa")
  local app; app="$(ls -d "$d"/Payload/*.app)"
  if out="$(codesign --verify --deep --strict "$app" 2>&1)"; then
    say "RESULT pack_ipa.$name.apple_verify=pass"
  else
    say "ERROR pack_ipa.$name.apple_verify=fail $(echo "$out" | head -1 | sed "s|$d/||")"
  fi
}

timeit pack_ipa.xcloom_adhoc --prepare "$clone" -- \
  "$XC" pack-ipa "$W/a.xcarchive" "$W/out.ipa" --signing-identity - --rust-sign --no-fallback --method development
verify_ipa "$W/out.ipa" xcloom_adhoc || true
say "ipa size: xcloom=$(wc -c <"$W/out.ipa" | tr -d ' ') bytes"
timeit pack_ipa.apple_codesign_ditto_adhoc --prepare "$clone" -- \
  /bin/sh "$BENCH_DIR/apple_pack_adhoc.sh" "$W/a.xcarchive" "$W/apple.ipa" "$W/stage"

verify_ipa "$W/apple.ipa" apple_codesign_ditto_adhoc || true
say "ipa size: apple=$(wc -c <"$W/apple.ipa" | tr -d ' ') bytes"
