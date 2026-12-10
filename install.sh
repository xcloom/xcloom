#!/bin/sh
# Installer for the prebuilt XCLoom binary (default: ~/.local/bin/xcloom).
#   curl --proto '=https' --tlsv1.2 -fsSL https://xcloom.dev/install.sh | sh
# License: Fair Source (FSL-1.1-ALv2, converts to Apache-2.0 after 2 years);
#          agent skills and manifests are Apache-2.0 (see docs/licensing.md).
#
# The release archive is verified against the release's checksums.txt (SHA-256)
# before anything is installed. Nothing is built from source automatically.
#
# Environment overrides:
#   XCLOOM_VERSION           release tag to install (default: latest), e.g. v0.10.0
#   XCLOOM_GITHUB_REPO       GitHub owner/repo (default: xcloom/xcloom)
#   XCLOOM_INSTALL_DIR       install directory (default: $HOME/.local/bin)
#   XCLOOM_INSTALL_BASE_URL  directory URL holding the release assets
#                            (default: the GitHub release download URL)
set -eu

REPO="${XCLOOM_GITHUB_REPO:-xcloom/xcloom}"
VERSION="${XCLOOM_VERSION:-latest}"
# Targets built and verified by install.sh from .github/workflows/release.yml.
PUBLISHED_TARGETS="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"

say_build_from_source() {
  echo "To build from source instead (needs Rust, see rust-toolchain.toml):" >&2
  echo "  cargo install --git https://github.com/$REPO.git xcloom-cli --no-default-features --locked" >&2
}

fail() {
  echo "error: $*" >&2
  exit 1
}

if [ -n "${XCLOOM_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$XCLOOM_INSTALL_DIR"
elif [ -n "${HOME:-}" ]; then
  INSTALL_DIR="$HOME/.local/bin"
else
  fail "HOME is not set; set HOME or XCLOOM_INSTALL_DIR before running install.sh"
fi

if [ -n "${XCLOOM_INSTALL_BASE_URL:-}" ]; then
  BASE_URL="${XCLOOM_INSTALL_BASE_URL%/}"
elif [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/$REPO/releases/latest/download"
else
  BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
fi

os=$(uname -s)
arch=$(uname -m)

# A shell under Rosetta (or an x86_64 terminal or IDE on Apple Silicon) reports x86_64;
# the native arm64 build is the one to install there.
running_under_rosetta() {
  for s in "$(command -v sysctl 2>/dev/null || true)" /usr/sbin/sysctl; do
    if [ -n "$s" ] && [ -x "$s" ]; then
      [ "$("$s" -n sysctl.proc_translated 2>/dev/null || true)" = "1" ]
      return
    fi
  done
  return 1
}
if [ "$os" = "Darwin" ] && [ "$arch" = "x86_64" ] && running_under_rosetta; then
  echo "note: this shell runs under Rosetta on Apple Silicon; installing the native arm64 build."
  arch=arm64
fi
if [ "$os" = "Linux" ]; then
  if [ -f /etc/alpine-release ] || (command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl); then
    echo "error: prebuilt xcloom Linux binaries target glibc >= 2.28 and are not compatible with musl/Alpine Linux." >&2
    echo "Published targets: $PUBLISHED_TARGETS" >&2
    say_build_from_source
    exit 1
  fi
fi
case "$os/$arch" in
  Darwin/arm64 | Darwin/aarch64) target="aarch64-apple-darwin" ;;
  Darwin/x86_64) target="x86_64-apple-darwin" ;;
  Linux/x86_64 | Linux/amd64) target="x86_64-unknown-linux-gnu" ;;
  Linux/aarch64 | Linux/arm64) target="aarch64-unknown-linux-gnu" ;;
  *)
    echo "error: no prebuilt xcloom binary is published for $os/$arch." >&2
    echo "Published targets: $PUBLISHED_TARGETS" >&2
    say_build_from_source
    exit 1
    ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  fail "neither sha256sum nor shasum is available on PATH; install coreutils (Linux) or ensure /usr/bin is on PATH (macOS) to verify the download"
fi
command -v curl >/dev/null 2>&1 || fail "curl is required on PATH to download release artifacts; install curl or ensure /usr/bin is on PATH"
command -v tar >/dev/null 2>&1 || fail "tar is required on PATH to extract the release archive; install tar or ensure /usr/bin is on PATH"

asset="xcloom-$target.tar.gz"
tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/xcloom-install.XXXXXX")
partial_bin="$INSTALL_DIR/.xcloom.partial.$$"
runtime_stage=""
trap 'rm -rf "$tmp_dir" "$partial_bin" ${runtime_stage:+"$runtime_stage"}' EXIT INT TERM

download() {
  # $1 = asset name, $2 = output path
  download_ok=0
  case "$BASE_URL" in
    file://*)
      if curl -fsSL "$BASE_URL/$1" -o "$2"; then
        download_ok=1
      fi
      ;;
    *)
      if curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/$1" -o "$2"; then
        download_ok=1
      fi
      ;;
  esac
  if [ "$download_ok" -ne 1 ]; then
    echo "error: could not download $BASE_URL/$1" >&2
    echo "The release ($VERSION) may not exist yet, or it has no asset for $target." >&2
    echo "Releases: https://github.com/$REPO/releases" >&2
    echo "Published targets: $PUBLISHED_TARGETS" >&2
    say_build_from_source
    exit 1
  fi
}

download "$asset" "$tmp_dir/$asset"
download "checksums.txt" "$tmp_dir/checksums.txt"

expected=$(awk -v f="$asset" '{ gsub(/\r$/, "") } $2 == f || $2 == "*" f || $2 == "./" f { print $1; exit }' "$tmp_dir/checksums.txt")
[ -n "$expected" ] || fail "no checksum for $asset in $BASE_URL/checksums.txt; refusing to install"
actual=$(sha256_of "$tmp_dir/$asset" | tr 'A-F' 'a-f')
expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
if [ "$actual" != "$expected" ]; then
  fail "checksum mismatch for $asset (expected $expected, got $actual); refusing to install"
fi

mkdir -p "$tmp_dir/extract"
tar -xzf "$tmp_dir/$asset" -C "$tmp_dir/extract" xcloom || fail "$asset does not contain an xcloom binary"
[ -f "$tmp_dir/extract/xcloom" ] || fail "$asset does not contain an xcloom binary"
chmod +x "$tmp_dir/extract/xcloom"

has_prebuilt_runtime=0
archive_entries=$(tar -tzf "$tmp_dir/$asset" 2>/dev/null || true)
if printf '%s\n' "$archive_entries" | grep -Fxq "runtime/ios/manifest.json"; then
  tar -xzf "$tmp_dir/$asset" -C "$tmp_dir/extract" \
    runtime/ios/manifest.json \
    runtime/ios/libXCLoomHotKernel.dylib \
    runtime/ios/libXCLoomDevOverlay.dylib || fail "$asset contains an incomplete runtime/ios bundle"
  has_prebuilt_runtime=1
fi

mkdir -p "$INSTALL_DIR"
# Copy next to the destination, then rename, so a failed copy never leaves a partial binary.
cp "$tmp_dir/extract/xcloom" "$partial_bin"
mv -f "$partial_bin" "$INSTALL_DIR/xcloom"

if [ "$has_prebuilt_runtime" -eq 1 ]; then
  runtime_parent="$(dirname "$INSTALL_DIR")/share/xcloom/runtime"
  runtime_dest="$runtime_parent/ios"
  runtime_stage="$runtime_parent/.ios.partial.$$"
  runtime_old="$runtime_parent/.ios.old.$$"
  mkdir -p "$runtime_parent"
  rm -rf "$runtime_stage" "$runtime_old"
  mkdir -p "$runtime_stage"
  cp "$tmp_dir/extract/runtime/ios/libXCLoomHotKernel.dylib" "$runtime_stage/libXCLoomHotKernel.dylib"
  cp "$tmp_dir/extract/runtime/ios/libXCLoomDevOverlay.dylib" "$runtime_stage/libXCLoomDevOverlay.dylib"
  cp "$tmp_dir/extract/runtime/ios/manifest.json" "$runtime_stage/manifest.json"
  chmod 755 "$runtime_stage/libXCLoomHotKernel.dylib" "$runtime_stage/libXCLoomDevOverlay.dylib"
  chmod 644 "$runtime_stage/manifest.json"
  if [ -d "$runtime_dest" ]; then
    mv "$runtime_dest" "$runtime_old"
  fi
  mv "$runtime_stage" "$runtime_dest"
  runtime_stage=""
  rm -rf "$runtime_old"
fi

echo "Installed xcloom ($target, archive sha256 $actual) to $INSTALL_DIR/xcloom"
if ! "$INSTALL_DIR/xcloom" --version; then
  fail "installed binary $INSTALL_DIR/xcloom failed to execute (--version); check OS/libc compatibility or build from source"
fi
# Same rule as the CLI: a variable turns telemetry off when it is set to anything but empty or 0.
telemetry_off_by_env() {
  for v in "${DO_NOT_TRACK:-}" "${XCLOOM_NO_TELEMETRY:-}"; do
    v=$(printf '%s' "$v" | tr -d '[:space:]')
    if [ -n "$v" ] && [ "$v" != "0" ]; then
      return 0
    fi
  done
  return 1
}
if ! telemetry_off_by_env; then
  echo "Telemetry: off by default (opt-in; no source code, paths, or project names). Enable with 'xcloom telemetry on' or XCLOOM_TELEMETRY=1 (https://github.com/$REPO/blob/main/docs/telemetry.md)."
fi

# PATH lines for the user's shell. Under $HOME the rc line keeps a literal $HOME.
case "$INSTALL_DIR" in
  "${HOME:-/nonexistent}"/*) rc_dir="\$HOME/${INSTALL_DIR#"$HOME"/}" ;;
  *) rc_dir="$INSTALL_DIR" ;;
esac
shell_name=$(basename "${SHELL:-sh}")
# The rc file names are printed for the user's shell to expand, so the tilde stays literal.
# shellcheck disable=SC2088
case "$shell_name" in
  fish)
    now_cmd="fish_add_path \"$INSTALL_DIR\""
    persist_note="fish_add_path also keeps it for new fish shells."
    persist_cmd=""
    ;;
  zsh) rc_file="~/.zshrc" ;;
  bash)
    if [ "$os" = "Darwin" ]; then rc_file="~/.bash_profile"; else rc_file="~/.bashrc"; fi
    ;;
  *) rc_file="~/.profile" ;;
esac
if [ "$shell_name" != "fish" ]; then
  now_cmd="export PATH=\"$INSTALL_DIR:\$PATH\""
  persist_note="To keep it for new $shell_name shells, add this line to $rc_file:"
  persist_cmd="echo 'export PATH=\"$rc_dir:\$PATH\"' >> $rc_file"
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*)
    echo "Next:"
    echo "  xcloom doctor   # check Xcode and simulators"
    echo "  xcloom init     # in your app's folder"
    echo "  xcloom build"
    ;;
  *)
    echo ""
    echo "note: $INSTALL_DIR is not on your PATH yet."
    echo "Add it for this shell:"
    echo "  $now_cmd"
    echo "$persist_note"
    if [ -n "$persist_cmd" ]; then
      echo "  $persist_cmd"
    fi
    echo ""
    echo "Next (these work before PATH is set):"
    echo "  \"$INSTALL_DIR/xcloom\" doctor   # check Xcode and simulators"
    echo "  \"$INSTALL_DIR/xcloom\" init     # in your app's folder"
    echo "  \"$INSTALL_DIR/xcloom\" build"
    ;;
esac
