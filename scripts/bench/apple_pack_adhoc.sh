#!/bin/sh
# Apple-tool baseline for bench-pack-ipa.sh: .xcarchive -> ad-hoc signed .ipa.
# usage: apple_pack_adhoc.sh ARCHIVE OUT_IPA STAGE_DIR
set -eu
archive="$1"; out="$2"; stage="$3"
app="$(ls -d "$archive"/Products/Applications/*.app | head -1)"
name="$(basename "$app")"
rm -rf "$stage" "$out"
mkdir -p "$stage/Payload"
ditto "$app" "$stage/Payload/$name"
dst="$stage/Payload/$name"
for b in "$dst"/Frameworks/*.framework "$dst"/PlugIns/*.appex; do
  [ -e "$b" ] && codesign --force -s - "$b"
done
codesign --force -s - "$dst"
ditto -c -k --norsrc --keepParent "$stage/Payload" "$out"
