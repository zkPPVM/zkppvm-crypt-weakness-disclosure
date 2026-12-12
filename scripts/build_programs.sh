#!/usr/bin/env bash
# Build the Rust programs (rv32im) and export flat images to prover/images/
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TOOLCHAIN_BIN="${RISCV_TOOLCHAIN_BIN:-$ROOT/third_party/xpack-riscv/bin}"
# Consistent with scripts/test.sh: also accept third_party at the workspace root (the current workspace uses this layout).
if [ -z "${RISCV_TOOLCHAIN_BIN:-}" ] \
    && [ ! -x "$TOOLCHAIN_BIN/riscv-none-elf-objcopy" ] \
    && [ -x "$ROOT/../third_party/xpack-riscv/bin/riscv-none-elf-objcopy" ]; then
  TOOLCHAIN_BIN="$ROOT/../third_party/xpack-riscv/bin"
fi
OBJCOPY="${OBJCOPY:-$TOOLCHAIN_BIN/riscv-none-elf-objcopy}"
if ! command -v "$OBJCOPY" >/dev/null 2>&1 && [ ! -x "$OBJCOPY" ]; then
  OBJCOPY=riscv-none-elf-objcopy   # fall back to PATH
fi
if ! command -v "$OBJCOPY" >/dev/null 2>&1 && [ ! -x "$OBJCOPY" ]; then
  echo "riscv-none-elf-objcopy not found; run ./scripts/fetch_toolchain.sh first" >&2
  echo "(if you only want to run demos you can skip this script: prover/images/ already has prebuilt images)" >&2
  exit 1
fi
if ! rustup target list --installed 2>/dev/null | grep -qx riscv32im-unknown-none-elf; then
  echo "missing Rust target: rustup target add riscv32im-unknown-none-elf" >&2
  exit 1
fi

TARGET=riscv32im-unknown-none-elf
# --check: build into a temporary directory and compare with prover/images/ to detect "source changed but image not updated"
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1
if [ "$CHECK" = 1 ]; then
  OUT="$(mktemp -d)"
else
  OUT=prover/images
fi
mkdir -p "$OUT"
COMMON_FLAGS=(-C link-arg=-Tprover/programs/link.ld -C link-arg=--entry=_start -C link-arg=--gc-sections)
RUSTFLAGS="${RUSTFLAGS:-} ${COMMON_FLAGS[*]}" cargo build --release --target "$TARGET" -p program-rsa-trial-division -p program-rsa-hastad-broadcast -p program-otp-reuse -p program-chacha20-nonce-reuse -p program-rsa-fermat-factor -p program-rsa-commonmod -p program-dsa-nonce-reuse-30bit -p program-md5-lengthext -p program-dsa-nonce-reuse-61bit -p program-bigmem -p program-loopbench
for g in rsa-trial-division rsa-hastad-broadcast rsa-fermat-factor rsa-commonmod dsa-nonce-reuse-30bit otp-reuse chacha20-nonce-reuse md5-lengthext dsa-nonce-reuse-61bit bigmem loopbench; do
  "$OBJCOPY" -O binary "target/$TARGET/release/program-$g" "$OUT/$g.bin"
  bytes="$(wc -c < "$OUT/$g.bin" | tr -d " ")"
  pad=$(( (4 - bytes % 4) % 4 ))
  if [ "$pad" -ne 0 ]; then
    dd if=/dev/zero bs=1 count="$pad" >> "$OUT/$g.bin" 2>/dev/null
    bytes=$((bytes + pad))
  fi
  printf "%-8s %6s bytes, %4s words\n" "$g" "$bytes" "$((bytes / 4))"
done

if [ "$CHECK" = 1 ]; then
  drift=0
  for g in rsa-trial-division rsa-hastad-broadcast rsa-fermat-factor rsa-commonmod dsa-nonce-reuse-30bit otp-reuse chacha20-nonce-reuse md5-lengthext dsa-nonce-reuse-61bit bigmem loopbench; do
    if ! cmp -s "prover/images/$g.bin" "$OUT/$g.bin"; then
      echo "stale image: prover/images/$g.bin"
      drift=1
    fi
  done
  rm -rf "$OUT"
  [ "$drift" = 0 ] && echo "all prover/images/*.bin match the program sources"
  exit "$drift"
fi
