#!/usr/bin/env bash
# Build the rv32emu reference emulator (for differential tests)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RV="$ROOT/third_party/rv32emu"
OUT="$ROOT/target"
mkdir -p "$OUT"

if [ ! -f "$RV/build/librv32emu.a" ]; then
  echo "rv32emu is not built yet; running make first (requires a C toolchain)"
  if [ ! -f "$RV/.config" ]; then
    (cd "$RV" && make mini_defconfig)
  fi
  (cd "$RV" && make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)")
  (cd "$RV" && make library)
fi

LIBS=("$RV/build/librv32emu.a")
if [ -f "$RV/build/softfloat/softfloat.a" ]; then
  LIBS+=("$RV/build/softfloat/softfloat.a")
fi
cc -O2 -std=gnu11 -I"$RV/include" "$ROOT/tests/oracle/oracle.c" \
   "${LIBS[@]}" -o "$OUT/oracle"
echo "built $OUT/oracle"
