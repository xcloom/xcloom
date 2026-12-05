#!/usr/bin/env bash
# Build the symbolication fixtures: universal (arm64 + x86_64) inline-heavy programs and dSYMs.
#   build.sh <out-dir>
# Variants: c-default (clang defaults, macOS 15 target), c-dwarf5 (-gdwarf-5), c-dwarf4
# (-gdwarf-4), swift (swiftc -O -g). The check reads the actual DWARF version from each dSYM.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?usage: build.sh <out-dir>}"
mkdir -p "$OUT"
cd "$OUT"

# Objects are kept on disk: dsymutil reads DWARF from the .o files named in the debug map.
build_c() { # <variant> <macos-min> [extra clang flags...]
  local v="$1" min="$2"; shift 2
  mkdir -p "$v/obj"
  for arch in arm64 x86_64; do
    xcrun clang -O2 -g "$@" -arch "$arch" -mmacosx-version-min="$min" -c "$HERE/inline.c" \
      -o "$v/obj/inline-$arch.o"
    xcrun clang -arch "$arch" -mmacosx-version-min="$min" "$v/obj/inline-$arch.o" -o "$v/obj/inlinec-$arch"
  done
  xcrun lipo -create "$v/obj/inlinec-arm64" "$v/obj/inlinec-x86_64" -output "$v/inlinec"
  xcrun dsymutil "$v/inlinec" -o "$v/inlinec.dSYM"
}

# Apple clang picks DWARF 5 by default only for recent deployment targets; c-default uses a
# macOS 15 target to get the toolchain default, the other two pin the version explicitly.
build_c c-default 15.0
build_c c-dwarf5 13.0 -gdwarf-5
build_c c-dwarf4 13.0 -gdwarf-4

mkdir -p swift/obj
for arch in arm64 x86_64; do
  xcrun swiftc -O -g -target "$arch-apple-macos13.0" -module-name InlineSwift -c \
    "$HERE/inline.swift" -o "swift/obj/inline-$arch.o"
  xcrun swiftc -target "$arch-apple-macos13.0" "swift/obj/inline-$arch.o" -o "swift/obj/inlineswift-$arch"
done
xcrun lipo -create swift/obj/inlineswift-arm64 swift/obj/inlineswift-x86_64 -output swift/inlineswift
xcrun dsymutil swift/inlineswift -o swift/inlineswift.dSYM
echo "sym fixtures in $OUT"
