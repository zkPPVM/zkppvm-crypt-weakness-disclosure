#!/usr/bin/env bash
# Download xPack RISC-V GCC into third_party/xpack-riscv (only needed to rebuild the programs / run differential tests)
# Usage: ./scripts/fetch_toolchain.sh [version]
#   version defaults to 15.2.0-1; HTTPS_PROXY can be used to set a proxy
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="${1:-15.2.0-1}"
DEST="$ROOT/third_party/xpack-riscv"

if [ -x "$DEST/bin/riscv-none-elf-gcc" ]; then
  echo "already exists: $DEST/bin/riscv-none-elf-gcc"
  exit 0
fi

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  PLAT=darwin-arm64 ;;
  Darwin-x86_64) PLAT=darwin-x64 ;;
  Linux-x86_64)  PLAT=linux-x64 ;;
  Linux-aarch64) PLAT=linux-arm64 ;;
  *) echo "unknown platform: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

NAME="xpack-riscv-none-elf-gcc-$VER"
URL="https://github.com/xpack-dev-tools/riscv-none-elf-gcc-xpack/releases/download/v$VER/$NAME-$PLAT.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "downloading $URL"
curl -fL --retry 3 -o "$TMP/tc.tar.gz" "$URL"
mkdir -p "$ROOT/third_party"
tar -xzf "$TMP/tc.tar.gz" -C "$TMP"
mv "$TMP/$NAME" "$DEST"
echo "done: $DEST/bin/riscv-none-elf-gcc"
